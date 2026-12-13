from pathlib import Path
import pytest
from gpt_trace_transport.local_templates import atomic_json
from gpt_trace_transport.workspace import Workspace


def create(image, backing):
    image.write_text(str(backing))


def validate(image, backing):
    assert image.read_text() == str(backing)


def test_workspace_retires_only_after_durable_output(tmp_path):
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    workspace = Workspace(tmp_path, tmp_path / 'scope' / 'active.qcow2', {'task': 'fixture'})
    workspace.allocate(base, create=create, validate_image=validate)
    with pytest.raises(RuntimeError, match='previous workspace'):
        workspace.allocate(base, create=create, validate_image=validate)
    proof = tmp_path / 'completed.json'
    atomic_json(proof, {'sha256': 'fixture'})
    workspace.retire(proof, validate_image=validate)
    assert not workspace.image.exists()
    assert not workspace.journal.exists()
    for _ in range(3):
        workspace.allocate(base, create=create, validate_image=validate)
        workspace.retire(proof, validate_image=validate)
    assert list(workspace.image.parent.iterdir()) == []


def test_workspace_never_removes_unknown_image(tmp_path):
    image = tmp_path / 'active.qcow2'
    image.write_text('unknown')
    workspace = Workspace(tmp_path, image, 'fixture')
    with pytest.raises(RuntimeError, match='unregistered'):
        workspace.reconcile(validate_image=validate)
    assert image.read_text() == 'unknown'


def test_workspace_refuses_shared_inode(tmp_path):
    import os
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    workspace = Workspace(tmp_path, tmp_path / 'active.qcow2', 'fixture')
    workspace.allocate(base, create=create, validate_image=validate)
    os.link(workspace.image, tmp_path / 'reference')
    proof = tmp_path / 'completed.json'
    atomic_json(proof, {'done': True})
    with pytest.raises(RuntimeError, match='exclusively owned'):
        workspace.retire(proof, validate_image=validate)
    assert workspace.image.exists()


def test_retirement_recovers_after_interruption(tmp_path, monkeypatch):
    base = tmp_path / 'base'
    base.write_bytes(b'base')
    base.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'work.qcow2', 'fixture')
    w.allocate(base, create=create, validate_image=validate)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    original = w.reconcile
    def interrupted(**kwargs):
        raise InterruptedError('simulated stop after retirement publication')
    monkeypatch.setattr(w, 'reconcile', interrupted)
    with pytest.raises(InterruptedError):
        w.retire(proof, validate_image=validate)
    assert w.image.exists() and w.journal.exists()
    monkeypatch.setattr(w, 'reconcile', original)
    assert w.reconcile(validate_image=validate) is None
    assert not w.image.exists() and not w.journal.exists()


def test_completed_historical_workspace_retirement_is_recoverable(tmp_path, monkeypatch):
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'warm.retry-1.qcow2', {'task': 'fixture'})
    create(w.image, base)
    assert w.adopt_completed(base, validate_image=validate)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    original = w.reconcile
    def interrupted(**kwargs):
        raise InterruptedError('retirement interrupted')
    monkeypatch.setattr(w, 'reconcile', interrupted)
    with pytest.raises(InterruptedError):
        w.retire(proof, validate_image=validate)
    monkeypatch.setattr(w, 'reconcile', original)
    assert not w.adopt_completed(base, validate_image=validate)
    assert not w.image.exists() and not w.journal.exists()


def test_active_workspace_resolves_its_own_parent(tmp_path):
    old = tmp_path / 'old-common.qcow2'
    current = tmp_path / 'current-common.qcow2'
    for path in (old, current):
        path.write_text(path.name)
        path.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'scope/warm.active.qcow2', {'task': 'fixture'})
    w.allocate(old, create=create, validate_image=validate)
    assert w.active_backing(validate_image=validate) == old
    assert not old.samefile(current)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    assert w.adopt_completed(old, validate_image=validate)
    w.retire(proof, validate_image=validate)
    assert old.is_file() and current.is_file() and not w.image.exists()
    w.allocate(current, create=create, validate_image=validate)
    assert w.active_backing(validate_image=validate) == current


def test_active_workspace_with_missing_parent_is_preserved(tmp_path):
    base = tmp_path / 'base.qcow2'
    base.write_text('base')
    base.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'warm.active.qcow2', 'fixture')
    w.allocate(base, create=create, validate_image=validate)
    base.rename(tmp_path / 'moved.qcow2')
    with pytest.raises(RuntimeError, match='recorded workspace backing is missing'):
        w.active_backing(validate_image=validate)
    assert w.image.exists() and w.journal.exists()


@pytest.fixture
def common_workspace_inputs(tmp_path):
    import hashlib
    import json
    import build_local_templates as builder
    from types import SimpleNamespace

    def sha(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def image(path, backing):
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, {'format': 'qcow2', 'backing-filename-format': 'qcow2',
                           'backing-filename': str(backing), 'fixture': str(path)})
        return path

    golden = image(tmp_path / 'golden.qcow2', None)
    old = image(tmp_path / '.build-old/common.qcow2', golden)
    current = image(tmp_path / '.build-current/common.qcow2', golden)
    stable = {'schema_version': 2, 'recipe_version': 2, 'template_abi': 1,
              'pins': {}, 'source_fingerprint': sha('pins'), 'security': {},
              'architecture': 'x86_64', 'golden_sha256': sha('golden'),
              'golden_provenance_sha256': sha('provenance'), 'golden_provenance': {}}
    prior = {'compatibility': stable, 'pool_inputs_sha256': sha('pool'),
             'recipe_inputs_sha256': sha('recipe'), 'apt_inputs_sha256': sha('apt')}
    identity = dict(prior)
    manifest = {'schema_version': 1, 'artifacts': {}, 'installed_before': {}, 'installed_after': {}}
    archive_proof = {'kind': 'verified-input-archives'}
    inventory = {'conda_explicit': 'explicit', 'pip_freeze': 'freeze'}
    item = {'env_hash': 'fixture'}
    atomic_json(old.parent / 'build-identity.json', prior)
    os_path = old.parent / 'os/swe-gym-os/manifest.json'
    os_path.parent.mkdir(parents=True)
    atomic_json(os_path, manifest)
    marker = {'schema': 3, 'kind': 'common', 'template_abi': stable['template_abi'],
              'source_fingerprint': stable['source_fingerprint'], 'pool_inputs_sha256': prior['pool_inputs_sha256']}
    values = {builder.COMMON_COMPLETION: marker,
              builder.COMMON_INPUTS_COMPLETION: {**marker, 'kind': 'common-inputs',
                                                  'apt_inputs_sha256': prior['apt_inputs_sha256']},
              '/opt/swe-gym-lite/os-manifest.json': manifest,
              '/opt/swe-gym-lite/environment-cache-provenance.json': archive_proof,
              '/opt/swe-gym-lite/environments/fixture.json': inventory}

    def check(stages=None):
        return builder.task_workspace_common_compatible(
            old, current, [old.parent] if stages is None else stages, identity, item,
            manifest, archive_proof, inventory, base=golden,
            image_info=lambda path: json.loads(path.read_bytes()),
            completion_matches=lambda _image, path, expected: values[path] == expected,
            guest_json=lambda _image, path: values[path], native=SimpleNamespace())

    return SimpleNamespace(check=check, old=old, current=current, identity=identity,
                           values=values, builder=builder, sha=sha)


def test_distinct_common_inode_with_identical_verified_recipe_is_compatible(common_workspace_inputs):
    f = common_workspace_inputs
    assert not f.old.samefile(f.current)
    assert f.check()


def test_changed_recipe_inputs_do_not_admit_historical_workspace(common_workspace_inputs):
    f = common_workspace_inputs
    f.identity.update(pool_inputs_sha256=f.sha('other-pool'), recipe_inputs_sha256=f.sha('other-recipe'))
    assert not f.check()


def test_historical_common_can_reuse_equivalent_os_inputs(common_workspace_inputs):
    f = common_workspace_inputs
    f.identity.update(pool_inputs_sha256=f.sha('other-pool'))
    assert f.check()


@pytest.mark.parametrize('which', ['completion', 'input', 'environment', 'archive', 'unknown'])
def test_unverified_historical_common_is_not_retired_or_reused(common_workspace_inputs, which):
    f = common_workspace_inputs
    paths = {'completion': f.builder.COMMON_COMPLETION, 'input': f.builder.COMMON_INPUTS_COMPLETION,
             'environment': '/opt/swe-gym-lite/environments/fixture.json',
             'archive': '/opt/swe-gym-lite/environment-cache-provenance.json'}
    if which != 'unknown':
        f.values[paths[which]] = {}
    with pytest.raises(RuntimeError, match='retained'):
        f.check([] if which == 'unknown' else None)
    assert f.old.is_file() and f.current.is_file()


def test_workspace_alias_requires_complete_matching_backing_chain(tmp_path):
    import json
    import os
    import build_local_templates as builder
    golden = tmp_path / 'golden.qcow2'
    golden.write_text('golden')
    golden.chmod(0o444)
    def image(path, backing):
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, {'format': 'qcow2', 'backing-filename-format': 'qcow2',
                           'backing-filename': backing})
        return path
    original = image(tmp_path / 'old/common-parent/common.qcow2', str(golden))
    old = image(tmp_path / 'old/common.qcow2', 'common-parent/common.qcow2')
    new = tmp_path / 'current/common.qcow2'
    new.parent.mkdir()
    os.link(old, new)
    alias = new.parent / 'common-parent/common.qcow2'
    alias.parent.mkdir()
    os.link(original, alias)
    leaf = image(tmp_path / 'scratch/warm.active.qcow2', os.path.relpath(old, tmp_path / 'scratch'))
    info = lambda path: json.loads(path.read_bytes())
    builder.validate_workspace_backing(leaf, new, base=golden, image_info=info)
    alias.unlink()
    image(alias, str(golden))
    assert old.samefile(new) and not original.samefile(alias)
    with pytest.raises(RuntimeError, match='different ancestry'):
        builder.validate_workspace_backing(leaf, new, base=golden, image_info=info)


def test_real_qcow2_workspace_keeps_its_original_parent(tmp_path):
    import json
    import shutil
    import subprocess
    import build_local_templates as builder
    if not shutil.which('qemu-img') or not shutil.which('qemu-io'):
        pytest.skip('QEMU image tools unavailable')
    def command(*args):
        return subprocess.check_output(args)
    def info(path):
        return json.loads(command('qemu-img', 'info', '--output=json', str(path)))
    golden = tmp_path / 'golden.qcow2'
    command('qemu-img', 'create', '-f', 'qcow2', str(golden), '16M')
    golden.chmod(0o444)
    old, current = (tmp_path / name / 'common.qcow2' for name in ('old', 'current'))
    for path in (old, current):
        path.parent.mkdir()
        command('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(golden), str(path))
        path.chmod(0o444)
    def allocate(path, backing):
        command('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(backing), str(path))
    def validate_leaf(path, backing):
        builder.validate_workspace_backing(path, backing, base=golden, image_info=info)
    w = Workspace(tmp_path, tmp_path / 'scratch/warm.active.qcow2', {'task': 'fixture'})
    w.allocate(old, create=allocate, validate_image=validate_leaf)
    command('qemu-io', '-f', 'qcow2', '-c', 'write -P 0x7d 0 4096', str(w.image))
    assert w.active_backing(validate_image=validate_leaf) == old
    command('qemu-io', '-r', '-f', 'qcow2', '-c', 'read -P 0x7d 0 4096', str(w.image))
    with pytest.raises(RuntimeError, match='backing identity changed'):
        validate_leaf(w.image, current)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    w.retire(proof, validate_image=validate_leaf)
    assert not w.image.exists() and old.is_file() and current.is_file()

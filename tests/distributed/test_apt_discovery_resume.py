"""Signed APT aliases must not inherit an interrupted transaction's names."""
from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

import superbench_pool as pool


def archive(stage, filename, data, *, folder='archives'):
    sha = hashlib.sha256(data).hexdigest()
    obj = stage / 'objects' / 'sha256' / sha[:2] / sha
    obj.parent.mkdir(parents=True, exist_ok=True)
    if not obj.exists():
        obj.write_bytes(data)
    alias = stage / 'apt' / folder / filename
    alias.parent.mkdir(parents=True, exist_ok=True)
    os.link(obj, alias)
    return sha, obj, alias


def system_plan(sha, size, filename):
    record = {'sha256': sha, 'package': 'fixture', 'version': '2', 'architecture': 'amd64'}
    plan = {sha: {key: value for key, value in record.items() if key != 'sha256'} | {
        'url': 'https://example.invalid/pool/' + filename, 'filename': filename, 'size': size}}
    return record, plan


@pytest.mark.parametrize('same_filename', [False, True])
def test_resumed_apt_uses_only_new_signed_transaction(tmp_path, monkeypatch, same_filename):
    old = tmp_path / 'old'
    new = tmp_path / 'new'
    old.mkdir(); new.mkdir()
    (old / 'STAGING').write_text('interrupted acquisition')
    current_name = 'fixture_2_amd64.deb'
    old_name = current_name if same_filename else 'fixture_1_amd64.deb'
    old_sha, old_obj, old_alias = archive(old, old_name, b'previous signed archive')
    payload = b'current signed archive'
    sha, obj, _ = archive(old, 'retained-current.deb', payload, folder='retained')
    assert pool.salvage_verified_stage(old, new, reuse_plans=False) == {old_sha, sha}
    candidate = pool.Pool(new)
    record, plan = system_plan(sha, len(payload), current_name)
    candidate._planned_apt = plan
    candidate._metadata_apt_closure = {'requested': ['fixture'], 'resolved': [record]}
    runtime = {'root': new / 'native', 'apt_install_lock': pool._OwnedLock()}
    runtime['root'].mkdir()
    calls = []

    def install(argv, observed_runtime, *, install_apt):
        assert observed_runtime is runtime and install_apt
        folder, = argv
        manifest = json.loads((folder/'acquired.json').read_bytes())
        assert manifest['artifacts'] == {current_name: {**record, 'size': len(payload)}}
        assert (folder/current_name).samefile(obj)
        calls.append(folder)

    monkeypatch.setattr(candidate, 'download', lambda *args, **kwargs: pytest.fail('verified bytes downloaded again'))
    candidate.native_guest = SimpleNamespace(run=install)
    try:
        pool._ensure_metadata_apt(candidate, runtime)
        pool._ensure_metadata_apt(candidate, runtime)
        assert calls == [runtime['root']/'apt-input']
        assert sorted(path.name for path in (new/'apt/archives').glob('*.deb')) == [current_name]
        assert (new/'apt/archives'/current_name).samefile(obj)
        assert (candidate.objects/old_sha[:2]/old_sha).samefile(old_obj)
        assert old_alias.samefile(old_obj)
        assert old_alias.read_bytes() == b'previous signed archive'
    finally:
        candidate._pip_cache_context.cleanup()


@pytest.mark.parametrize('defect', ['foreign-system', 'wrong-plan', 'foreign-private', 'missing-private', None])
def test_signed_apt_guest_inputs_fail_closed(tmp_path, monkeypatch, defect):
    stage = tmp_path / 'stage'
    candidate = pool.Pool(stage)
    body = b'current signed archive'
    filename = 'fixture_2_amd64.deb'
    sha, _, _ = archive(stage, filename, body)
    record, plan = system_plan(sha, len(body), filename)
    private_sha = hashlib.sha256(b'private bytes').hexdigest()
    private_record = {'sha256': private_sha, 'package': 'private', 'version': '1', 'architecture': 'amd64',
                      'private_libraries': {'soname:fixture.so': {'member': 'usr/lib/fixture.so'}}}
    if defect != 'missing-private':
        archive(stage, 'private_1_amd64.deb', b'private bytes', folder='isolated')
    if defect == 'foreign-private':
        archive(stage, 'foreign_1_amd64.deb', b'foreign', folder='isolated')
    if defect == 'foreign-system':
        archive(stage, 'obsolete_1_amd64.deb', b'obsolete')
    if defect == 'wrong-plan':
        plan[sha]['version'] = '1'
    candidate._planned_apt = plan
    candidate._metadata_apt_closure = {'requested': ['fixture', 'private'], 'resolved': [record, private_record]}
    runtime = {'root': stage/'native', 'apt_install_lock': pool._OwnedLock()}
    runtime['root'].mkdir()
    calls = []
    def install(argv, runtime, **kwargs):
        folder, = argv
        manifest = json.loads((folder/'acquired.json').read_bytes())
        assert manifest['artifacts'] == {filename: {**record, 'size': len(body)},
            'private_1_amd64.deb': {**private_record, 'size': len(b'private bytes')}}
        calls.append(folder)
    candidate.native_guest = SimpleNamespace(run=install)
    monkeypatch.setattr(candidate, 'download', lambda *args, **kwargs: pytest.fail('unexpected transfer'))
    try:
        if defect is None:
            pool._ensure_metadata_apt(candidate, runtime)
            assert len(calls) == 1
        else:
            diagnostics = {'foreign-system': 'archive aliases differ from signed plan',
                           'wrong-plan': 'signed APT plan differs from resolved closure',
                           'foreign-private': 'private APT archive outside unique signed closure',
                           'missing-private': 'lacks signed private APT archives'}
            with pytest.raises(RuntimeError, match=diagnostics[defect]):
                pool._ensure_metadata_apt(candidate, runtime)
            assert not calls and not runtime.get('apt_installed')
            assert not (runtime['root']/'apt-input').exists()
    finally:
        candidate._pip_cache_context.cleanup()

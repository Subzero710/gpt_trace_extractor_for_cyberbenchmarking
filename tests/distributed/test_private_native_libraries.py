from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pool = load(ROOT/'scripts/superbench_pool.py')
os_packages = load(ADAPTER/'os_packages.py')


@pytest.fixture
def signed_index_fixture(tmp_path):
    # APT's solver and URI/SHA selection are real. The Packages bytes are a
    # local fixture, not a live authenticated distribution repository.
    architecture = subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()
    package = tmp_path/'package'
    (package/'DEBIAN').mkdir(parents=True)
    soname = 'libgpttrace_private_fixture.so.1'
    library_dir = package/'usr/lib/gpttrace-private-fixture'
    library_dir.mkdir(parents=True)
    source = tmp_path/'library.c'
    source.write_text('int fixture_value(void) { return 42; }\n')
    payload = library_dir/(soname+'.0')
    subprocess.run(['gcc','-shared','-fPIC','-Wl,-soname,'+soname,str(source),'-o',str(payload)],check=True)
    (library_dir/soname).symlink_to(payload.name)
    (package/'DEBIAN/control').write_text('Package: fixture-legacy\nVersion: 1\nArchitecture: '+architecture+
        '\nMaintainer: Test <test@example.invalid>\nConflicts: fixture-modern\nDescription: fixture\n')
    # An executable maintainer script must never be run by private extraction.
    (package/'DEBIAN/postinst').write_text('#!/bin/sh\nexit 99\n')
    (package/'DEBIAN/postinst').chmod(0o755)
    archive = tmp_path/('fixture-legacy_1_'+architecture+'.deb')
    subprocess.run(['dpkg-deb','--build',str(package),str(archive)],check=True,capture_output=True)
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    stage = tmp_path/'stage'
    candidate = pool.Pool(stage)
    obj = candidate.objects/sha[:2]/sha
    obj.parent.mkdir();obj.write_bytes(archive.read_bytes())
    apt = stage/'apt';apt.mkdir()
    for path in ('lists','lists/partial','archives'):
        (apt/path).mkdir()
    (apt/'sources').write_text('deb [arch='+architecture+'] https://fixture.invalid/repo fixture main\n')
    status = ('Package: fixture-modern\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: '+architecture+'\nVersion: 1\nDescription: fixture\n\n')
    (apt/'status').write_text(status)
    (apt/('lists/fixture.invalid_repo_dists_fixture_main_binary-'+architecture+'_Packages')).write_text(
        'Package: fixture-legacy\nArchitecture: '+architecture+'\nVersion: 1\nConflicts: fixture-modern\nFilename: pool/'+archive.name+'\nSize: '+str(archive.stat().st_size)+'\nSHA256: '+sha+'\nDescription: fixture\n\n'
        'Package: fixture-base\nArchitecture: '+architecture+'\nVersion: 1\nFilename: pool/fixture-base.deb\nSize: 10\nSHA256: '+'b'*64+'\nDescription: fixture\n\n')
    opts = ['-o','Dir::Etc::sourcelist='+str(apt/'sources'),'-o','Dir::Etc::sourceparts=-',
        '-o','Dir::State::Lists='+str(apt/'lists'),'-o','Dir::State::status='+str(apt/'status'),
        '-o','Dir::Cache::Archives='+str(apt/'archives'),'-o','APT::Architecture='+architecture,'-o','APT::Architectures='+architecture]
    paths = [(library_dir/soname).relative_to(package).as_posix()]
    key = 'soname:'+soname+'@'+hashlib.sha256(json.dumps(paths,separators=(',',':')).encode()).hexdigest()
    return candidate, apt, opts, architecture, soname, key, paths, payload, archive, sha


def test_real_apt_conflict_is_removed_from_system_transaction(signed_index_fixture):
    candidate,apt,opts,arch,soname,key,paths,payload,archive,sha = signed_index_fixture
    scope = os_packages.native_scope('environment','fixture')
    scoped, = os_packages.scoped_native_requirements({key:paths},scope)
    with pytest.raises(subprocess.CalledProcessError) as error:
        pool._apt_simulate(opts,{'fixture-legacy','fixture-base'})
    assert 'fixture-modern' in error.value.output and 'remove is disabled' in error.value.output
    providers = {scoped:{'package':'fixture-legacy','paths':paths,'observed_paths':paths}}
    private = pool._private_native_providers(providers,{scoped:set()},{'fixture-base'})
    assert private == providers
    assert not pool._private_native_providers(providers,{scoped:set()},{'fixture-base','fixture-legacy'})
    assert not pool._private_native_providers(providers,{scoped:{('fixture-legacy',paths[0])}},{'fixture-base'})
    assert pool._apt_simulate(opts,{'fixture-base'}) == {'fixture-base':'1'}
    records = pool._acquire_private_native(candidate,apt,opts,private,arch)
    assert len(records) == 1 and records[0]['sha256'] == sha
    assert providers[scoped]['placement'] == 'isolated'
    assert (apt/'isolated'/archive.name).samefile(candidate.objects/sha[:2]/sha)
    assert not list((apt/'archives').glob('*.deb'))
    assert records[0]['private_libraries'][scoped]['sha256'] == hashlib.sha256(payload.read_bytes()).hexdigest()


@pytest.mark.skipif(os.geteuid()!=0,reason='root-owned private store fixture required')
def test_real_deb_extraction_scope_and_loader(signed_index_fixture,tmp_path,monkeypatch):
    candidate,apt,opts,arch,soname,key,paths,payload,archive,sha = signed_index_fixture
    scope = os_packages.native_scope('environment','fixture')
    scoped, = os_packages.scoped_native_requirements({key:paths},scope)
    other = os_packages.native_scope('environment','other')
    providers = {scoped:{'package':'fixture-legacy','paths':paths,'observed_paths':paths},
                 key:{'package':'fixture-legacy','paths':paths,'observed_paths':paths}}
    records = pool._acquire_private_native(candidate,apt,opts,providers,arch)
    record = {**records[0],'size':archive.stat().st_size}
    manifest = {'schema_version':1,'artifacts':{archive.name:record},'native_headers':providers}
    root = tmp_path/'private'
    monkeypatch.setattr(os_packages,'PRIVATE_LIBRARY_ROOT',root)
    os_packages.install_private_libraries(apt/'isolated',manifest)
    os_packages.validate_private_libraries(manifest)
    assert {p.name for p in root.iterdir()} == {'objects',scope}
    assert not (root/other).exists()
    assert not os_packages.private_library_environment(other,{})
    assert os_packages.private_library_environment(scope,{}) == {'LD_LIBRARY_PATH':str(root/scope)}
    assert os_packages.private_library_environment(scope,{'LD_LIBRARY_PATH':str(root/scope)}) == {'LD_LIBRARY_PATH':str(root/scope)}
    with pytest.raises(RuntimeError,match='another environment'):
        os_packages.private_library_environment(other,{'LD_LIBRARY_PATH':str(root/scope)})
    source = tmp_path/'consumer.c';source.write_text('extern int fixture_value(void); int main(void){return fixture_value()!=42;}')
    consumer = tmp_path/'consumer'
    subprocess.run(['gcc',str(source),'-L'+str(payload.parent),'-l:'+soname,'-o',str(consumer)],check=True)
    assert subprocess.run([str(consumer)],env={},capture_output=True).returncode != 0
    assert subprocess.run([str(consumer)],env=os_packages.private_library_environment(scope,{}),capture_output=True).returncode == 0
    prefix = tmp_path/'prefix';(prefix/'lib').mkdir(parents=True)
    os_packages.install_private_activation(prefix,scope)
    activate = prefix/'etc/conda/activate.d/gpttrace-private-elf.sh'
    deactivate = prefix/'etc/conda/deactivate.d/gpttrace-private-elf.sh'
    raw = subprocess.check_output(['bash','-c','set -e; source "$1"; printf "%s\\n" "$LD_LIBRARY_PATH"; source "$2"; test "${LD_LIBRARY_PATH+x}" != x','fixture',str(activate),str(deactivate)],env={},text=True)
    assert raw.strip() == str(root/scope)
    (prefix/'lib'/soname).write_bytes(b'conflict')
    with pytest.raises(RuntimeError,match='shadow'):
        os_packages.private_library_environment(scope,{},prefix=prefix)
    # An archive classified as isolated is never given to the dpkg installer.
    calls = []
    monkeypatch.setattr(os_packages,'_install_archives',lambda command,log:calls.append(command))
    os_packages._install_verified(apt/'isolated',manifest)
    assert not calls
    # Scope expansion is additive, not a system package installation.
    previous_record = {**record,'private_libraries':{key:record['private_libraries'][key]}}
    inventory = {'fixture-modern':{'version':'1','architecture':arch}}
    previous = {**manifest,'artifacts':{archive.name:previous_record},'requested':['fixture-legacy'],
                'installed_before':inventory,'installed_after':inventory}
    current = {**previous,'artifacts':{archive.name:record}}
    assert os_packages.additive_os_delta(previous,current) == {archive.name:record}
    assert os_packages.additive_os_delta(current,previous) is None
    # Changing a private byte invalidates the manifest.
    target = root/scope/soname;target.chmod(0o644);target.write_bytes(b'changed');target.chmod(0o444)
    with pytest.raises(RuntimeError,match='differs'):
        os_packages.validate_private_libraries(manifest)

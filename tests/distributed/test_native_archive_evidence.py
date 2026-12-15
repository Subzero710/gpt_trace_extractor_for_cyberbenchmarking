from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load('native_requirements')
pool_module = load('superbench_pool')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_wheel(path, members):
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as wheel:
        for name, source in members.items():
            wheel.write(source, name)
    return path


def compile_shared(tmp_path, filename, source, *args):
    code = tmp_path / (filename + '.c')
    code.write_text(source)
    binary = tmp_path / filename
    subprocess.run(['gcc', '-shared', '-fPIC', str(code), *args, '-o', str(binary)], check=True)
    return binary


def report(path, kind, scratch):
    return {'status': 'inspected', 'kind': kind,
            **native.inspect_elf_archive(path, path.name, kind, scratch=scratch)}


@pytest.fixture
def native_archives(tmp_path):
    provider = compile_shared(tmp_path, 'libfixture_provider.so.1',
                              'int fixture_value(void) { return 73; }',
                              '-Wl,-soname,libfixture_provider.so.1')
    consumer = compile_shared(tmp_path, 'consumer.so',
                              'extern int fixture_value(void); int value(void) { return fixture_value(); }',
                              '-L' + str(tmp_path), '-l:' + provider.name,
                              '-Wl,-rpath,$ORIGIN')
    consumer_wheel = make_wheel(tmp_path / 'consumer.whl', {'consumer/consumer.so': consumer})
    provider_wheel = make_wheel(tmp_path / 'provider.whl', {'provider_runtime/lib/' + provider.name: provider})
    return provider, consumer, consumer_wheel, provider_wheel


def test_native_scope_retains_real_wheel_provider_without_claiming_visibility(tmp_path, native_archives):
    provider, consumer, consumer_wheel, provider_wheel = native_archives
    a, b = digest(consumer_wheel), digest(provider_wheel)
    reports = {a: report(consumer_wheel, 'wheel', tmp_path), b: report(provider_wheel, 'wheel', tmp_path)}
    graph = native.native_link_candidates(reports, (a, b))
    edge, = [row for row in graph['requirements'] if row['needed'] == provider.name]
    assert edge['archive_sha256'] == a
    assert edge['candidates'] == [{'archive_sha256': b, 'kind': 'wheel',
                                  'member': 'provider_runtime/lib/' + provider.name,
                                  'matches': ['filename', 'soname'], 'aliases': []}]
    assert graph['coverage'] == 'archive-candidates-not-loader-proof'
    assert native.native_link_candidates(reports, (a,))['requirements'][0]['candidates'] == []
    # Inspecting a distribution is not proof that its libraries are visible.
    consumer_dir = tmp_path / 'installed' / 'consumer'
    provider_dir = tmp_path / 'installed' / 'provider_runtime' / 'lib'
    consumer_dir.mkdir(parents=True)
    provider_dir.mkdir(parents=True)
    (consumer_dir / consumer.name).write_bytes(consumer.read_bytes())
    (provider_dir / provider.name).write_bytes(provider.read_bytes())
    code = 'import ctypes,sys; print(ctypes.CDLL(sys.argv[1]).value())'
    env = {k: v for k, v in os.environ.items() if not k.startswith('LD_')}
    command = [sys.executable, '-I', '-B', '-c', code, str(consumer_dir / consumer.name)]
    failed = subprocess.run(command, env=env, capture_output=True, text=True)
    assert failed.returncode != 0 and provider.name in failed.stderr
    loaded = subprocess.run(command, env={**env, 'LD_LIBRARY_PATH': str(provider_dir)},
                            capture_output=True, text=True, check=True)
    assert loaded.stdout.strip() == '73'


def test_native_graph_keeps_competing_archive_providers_and_abi_separate(tmp_path, native_archives):
    provider, _, consumer_wheel, provider_wheel = native_archives
    conda = tmp_path / 'fixture.tar.bz2'
    with tarfile.open(conda, 'w:bz2') as archive:
        archive.add(provider, arcname='lib/physical-provider.so')
        alias = tarfile.TarInfo('lib/' + provider.name)
        alias.type = tarfile.SYMTYPE
        alias.linkname = 'physical-provider.so'
        archive.addfile(alias)
    deb_dir = tmp_path / 'deb'
    (deb_dir / 'DEBIAN').mkdir(parents=True)
    (deb_dir / 'DEBIAN/control').write_text('Package: fixture-native\nVersion: 1\nArchitecture: all\nMaintainer: fixture <fixture@example.invalid>\nDescription: fixture\n')
    (deb_dir / 'usr/lib').mkdir(parents=True)
    (deb_dir / 'usr/lib' / provider.name).write_bytes(provider.read_bytes())
    deb = tmp_path / 'fixture.deb'
    subprocess.run(['dpkg-deb', '--build', str(deb_dir), str(deb)], check=True, capture_output=True)
    archives = {digest(path): report(path, kind, tmp_path) for path, kind in (
        (consumer_wheel, 'wheel'), (provider_wheel, 'wheel'), (conda, 'conda'), (deb, 'deb'))}
    edge, = [row for row in native.native_link_candidates(archives, archives)['requirements'] if row['needed'] == provider.name]
    assert {row['kind'] for row in edge['candidates']} == {'wheel', 'conda', 'deb'}
    conda_candidate, = [row for row in edge['candidates'] if row['kind'] == 'conda']
    assert conda_candidate['aliases'] == ['lib/' + provider.name]
    assert conda_candidate['matches'] == ['alias', 'soname']
    wrong = archives[digest(provider_wheel)]['elf']['provider_runtime/lib/' + provider.name]
    wrong['machine'] += 1
    edge, = [row for row in native.native_link_candidates(archives, archives)['requirements'] if row['needed'] == provider.name]
    assert {row['kind'] for row in edge['candidates']} == {'conda', 'deb'}
    absent = 'f' * 64
    archives[absent] = {'status': 'uninspected', 'kind': 'wheel'}
    assert native.native_link_candidates(archives, archives)['uninspected'] == [absent]
    with pytest.raises(RuntimeError, match='unknown artifact'):
        native.native_link_candidates(archives, ('e' * 64,))


def test_phase_one_collects_cached_bytes_once_and_records_uninspected_candidates(tmp_path, native_archives, monkeypatch):
    _, _, consumer, provider = native_archives
    acquired, absent = digest(consumer), digest(provider)
    pool = pool_module.Pool(tmp_path / 'stage')
    pool._planned_conda = {}
    pool._planned_apt = {}
    pool._metadata_apt_closure = {'resolved': []}
    pool.put(consumer, 'python-exploration', 'fixture')
    rows = [{'kind': 'wheel', 'filename': path.name, 'sha256': sha}
            for path, sha in ((consumer, acquired), (provider, absent))]
    catalog = {'artifacts': {sha: {'size': path.stat().st_size} for path, sha in ((consumer, acquired), (provider, absent))},
               'candidates': {'closure': [{'packages': rows}, {'packages': rows}]}}
    pool_module.write_new(pool.stage / 'metadata/pip-exploration.json', json.dumps(catalog))
    def forbidden(*args, **kwargs):
        pytest.fail('archive discovery must not download deferred bytes')
    monkeypatch.setattr(pool, 'download', forbidden)
    calls = []
    def inspect(argv):
        calls.append(argv)
        return subprocess.check_output([str(x) for x in argv])
    monkeypatch.setattr(pool_module, '_native_discovery_command', inspect)
    pool_module._collect_native_archive_evidence(pool)
    evidence = json.loads((pool.stage / 'metadata/native-archive-evidence.json').read_bytes())
    assert len(calls) == 1
    assert evidence['coverage'] == 'archive-candidates-not-loader-proof'
    assert evidence['golden'] == 'uninspected'
    assert evidence['archives'][absent]['status'] == 'uninspected'
    receipt = evidence['archives'][acquired]
    assert receipt['status'] == 'inspected'
    assert digest(pool.stage / receipt['receipt']) == receipt['receipt_sha256']
    inspections, builds = native.read_native_archive_evidence(pool.stage,
        expected_manifest_sha256=digest(pool.stage / 'metadata/native-archive-evidence.json'))
    assert builds == {}
    assert native.native_link_candidates(inspections, (acquired, absent))['uninspected'] == [absent]
    # A new attempt imports the exact evidence rather than decompressing the
    # same authenticated bytes a second time.
    resumed = pool_module.Pool(tmp_path / 'resumed')
    resumed._planned_conda = {}
    resumed._planned_apt = {}
    resumed._metadata_apt_closure = {'resolved': []}
    resumed.checkpoint_sources = (pool.stage,)
    resumed.put(consumer, 'python-exploration', 'fixture')
    pool_module.write_new(resumed.stage / 'metadata/pip-exploration.json', json.dumps(catalog))
    monkeypatch.setattr(resumed, 'download', forbidden)
    monkeypatch.setattr(pool_module, '_native_discovery_command', forbidden)
    pool_module._collect_native_archive_evidence(resumed)
    assert json.loads((resumed.stage / 'metadata/native-archive-evidence.json').read_bytes()) == evidence
    (resumed.stage / receipt['receipt']).write_text('{}')
    with pytest.raises(RuntimeError, match='digest differs'):
        native.read_native_archive_evidence(resumed.stage,
            expected_manifest_sha256=digest(resumed.stage / 'metadata/native-archive-evidence.json'))


def test_conda_v2_native_inventory_preserves_payload_aliases(tmp_path, native_archives):
    provider, _, _, _ = native_archives
    payload = tmp_path / 'pkg-fixture.tar'
    with tarfile.open(payload, 'w') as archive:
        archive.add(provider, arcname='lib/physical.so')
        alias = tarfile.TarInfo('lib/' + provider.name)
        alias.type = tarfile.SYMTYPE
        alias.linkname = 'physical.so'
        archive.addfile(alias)
    compressed = payload.with_suffix('.tar.zst')
    subprocess.run(['zstd', '-q', str(payload), '-o', str(compressed)], check=True)
    conda = tmp_path / 'fixture.conda'
    with zipfile.ZipFile(conda, 'w') as archive:
        archive.write(compressed, compressed.name)
    evidence = native.inspect_elf_archive(conda, conda.name, 'conda', scratch=tmp_path)
    assert evidence['elf']['lib/physical.so']['soname'] == [provider.name]
    assert evidence['aliases'] == {'lib/' + provider.name: 'lib/physical.so'}


def test_source_build_evidence_is_not_a_runtime_installation_certificate(tmp_path, native_archives, monkeypatch):
    _, _, _, wheel = native_archives
    pool = pool_module.Pool(tmp_path / 'stage')
    pool._planned_conda = {}
    pool._planned_apt = {}
    pool._metadata_apt_closure = {'resolved': []}
    target, source = 'a' * 64, 'b' * 64
    pool._native_elf_built_wheels = {(target, source): {
        'path': wheel, 'sha256': digest(wheel), 'filename': wheel.name}}
    catalog = {'artifacts': {source: {'size': 0}}, 'candidates': {'closure': [{'packages': [
        {'kind': 'sdist', 'filename': 'fixture.tar.gz', 'sha256': source}]}]}}
    pool_module.write_new(pool.stage / 'metadata/pip-exploration.json', json.dumps(catalog))
    monkeypatch.setattr(pool_module, '_native_discovery_command',
                        lambda argv: subprocess.check_output([str(x) for x in argv]))
    pool_module._collect_native_archive_evidence(pool)
    inspections, builds = native.read_native_archive_evidence(pool.stage,
        expected_manifest_sha256=digest(pool.stage / 'metadata/native-archive-evidence.json'))
    assert inspections[source]['status'] == 'source-archive'
    assert native.native_link_candidates(inspections, (source,))['uninspected'] == [source]
    assert builds[target, source]['wheel_sha256'] == digest(wheel)
    assert builds[target, source]['elf']

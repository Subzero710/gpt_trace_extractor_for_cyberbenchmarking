import copy
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import conda_abi_lock as abi
import generate_swegym_conda_lock as generator


def test_real_missing_symbol_drives_archive_exclusion(tmp_path):
    good = tmp_path / 'good'
    bad = tmp_path / 'bad'
    good.mkdir()
    bad.mkdir()
    for folder, source in ((good, 'int required_symbol(void) { return 7; }'),
                           (bad, 'int unrelated_symbol(void) { return 8; }')):
        src = folder / 'provider.c'
        src.write_text(source)
        subprocess.run(['gcc', '-shared', '-fPIC', '-Wl,-soname,libprovider.so.1',
                        str(src), '-o', str(folder/'libprovider.so.1')], check=True)
    source = tmp_path/'consumer.c'
    source.write_text('extern int required_symbol(void); int main(void) { return required_symbol() != 7; }')
    consumer = tmp_path/'consumer'
    subprocess.run(['gcc', str(source), '-L'+str(good), '-l:libprovider.so.1', '-o', str(consumer)], check=True)
    elf = subprocess.check_output(['readelf', '-l', str(consumer)], text=True)
    loader = re.search(r'Requesting program interpreter: (.*?)\]', elf)[1]
    owners = {consumer: {'consumer'}, good/'libprovider.so.1': {'provider-good'}, bad/'libprovider.so.1': {'provider-bad'}}
    attempted = []
    def validate(candidate):
        folder = good if 'provider-good' in candidate else bad
        abi.probe(loader, consumer, {'PATH': os.environ['PATH'], 'LD_LIBRARY_PATH': str(folder)}, owners)
    def solve(excluded):
        attempted.append(excluded)
        assert excluded == {'provider-bad'}
        return ('consumer', 'provider-good')
    selected, conflicts = abi.search(('consumer','provider-bad'), solve, validate, budget=3)
    assert selected == ('consumer','provider-good')
    assert attempted == [frozenset({'provider-bad'})]
    assert 'undefined symbol: required_symbol' in conflicts[0]['diagnostic']
    assert conflicts[0]['owners'][0] == 'provider-bad'
    subprocess.run([str(consumer)], env={**os.environ, 'LD_LIBRARY_PATH': str(good)}, check=True)


def test_search_does_not_change_valid_transaction():
    def never(_):
        pytest.fail('valid original must not be resolved again')
    assert abi.search(('a', 'b'), never, lambda _: None, budget=3) == (('a','b'), [])


def test_search_excludes_exact_archive_not_package_name():
    def validate(row):
        if 'a' in row or 'b' in row:
            raise abi.RelocationConflict([next(x for x in ('a','b') if x in row)], 'bad relocation')
    visited = []
    def solve(excluded):
        visited.append(excluded)
        return ('b',) if excluded == {'a'} else ('c',)
    assert abi.search(('a',), solve, validate, budget=3)[0] == ('c',)
    assert visited == [frozenset({'a'}), frozenset({'a','b'})]


def test_unsatisfiable_and_infrastructure_errors_do_not_publish():
    def validate(_):
        raise abi.RelocationConflict(['a'], 'bad relocation')
    with pytest.raises(RuntimeError, match='no validated historical'):
        abi.search(('a',), lambda _: None, validate, budget=2)
    def infrastructure(_):
        raise OSError('disk error')
    with pytest.raises(OSError, match='disk error'):
        abi.search(('a',), lambda _: ('b',), infrastructure, budget=2)
    with pytest.raises(RuntimeError, match='excluded archive'):
        abi.search(('a',), lambda _: ('a',), validate, budget=2)


def test_archive_metadata_is_read_from_real_tar(tmp_path):
    archive = tmp_path/'pkg-1-build.tar.bz2'
    data = b'{"name":"pkg","version":"1","build":"build","depends":["lib >=2"]}'
    with tarfile.open(archive, 'w:bz2') as tar:
        entry = tarfile.TarInfo('info/index.json')
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    assert abi.archive_index(archive)['depends'] == ['lib >=2']


def proof_fixture():
    lock = {'artifacts': {'a': {'name':'python','version':'3.8.1'},
                          'b': {'name':'library','version':'1'},
                          'c': {'name':'library','version':'1'}},
            'environments': {'first': {'transactions':[{'key':'first','python':'3.8','packages':['a','b']}]},
                             'second': {'transactions':[{'key':'second','python':'3.8','packages':['a','c']}]}}}
    result = {'schema':1, 'conda_version':'conda 24.7.1',
              'target': {key: 'f'*64 for key in ('os_manifest_sha256','runtime_sha256','os_packages_sha256','validator_sha256')},
              'transactions': {}}
    for env in lock['environments'].values():
        tx = env['transactions'][0]
        result['transactions'][tx['key']] = {'original':copy.deepcopy(tx),'validated':copy.deepcopy(tx),'conflicts':[]}
    result['transactions']['first']['validated']['packages'] = ['a','c']
    result['transactions']['first']['conflicts'] = [{'packages':['a','b'],'owners':['b'],'diagnostic':'symbol'}]
    return lock, result


def test_publication_preserves_history_and_prunes_only_unused_active_archives():
    lock, result = proof_fixture()
    before = copy.deepcopy(lock)
    updated = generator.integrate_abi_result(lock, result)
    assert lock == before
    assert updated['environments']['second'] == lock['environments']['second']
    assert updated['environments']['first']['transactions'][0]['packages'] == ['a','c']
    assert set(updated['artifacts']) == {'a','c'}
    assert generator.historical_artifacts(updated) == lock['artifacts']
    assert updated['abi_provenance']['source_transactions']['first'] == lock['environments']['first']['transactions']


@pytest.mark.parametrize('defect', ['missing','rejected','unmotivated','unknown','python'])
def test_invalid_receipts_rejected(defect):
    lock, result = proof_fixture()
    first = result['transactions']['first']
    if defect == 'missing': del result['transactions']['second']
    if defect == 'rejected': first['validated']['packages'] = ['a','b']
    if defect == 'unmotivated': first['conflicts'] = []
    if defect == 'unknown': first['validated']['packages'] = ['a','d']
    if defect == 'python': first['validated']['python'] = '3.9'
    with pytest.raises(RuntimeError):
        generator.integrate_abi_result(lock, result)


def test_lock_atomic_publication_checks_source(tmp_path):
    path = tmp_path/'lock.json'
    path.write_bytes(b'old')
    with pytest.raises(RuntimeError, match='changed during validation'):
        generator.write_lock(path, {'new':True}, b'wrong')
    assert path.read_bytes() == b'old'
    generator.write_lock(path, {'new':True}, b'old')
    assert json.loads(path.read_bytes()) == {'new':True}


def test_validation_host_calls_have_finite_deadlines(tmp_path, monkeypatch):
    import ast
    import tomllib
    from types import SimpleNamespace

    image = tmp_path / 'common.qcow2'
    image.touch()
    timeout = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']['timeout_seconds']
    validation_timeout = timeout * 2
    calls = []
    def run(argv, *, check, timeout):
        assert check
        calls.append((argv, timeout))
        if '--run-command' in argv:
            raise subprocess.TimeoutExpired(argv, timeout)
        return subprocess.CompletedProcess(argv, 0)
    def output(argv, *, timeout, text=False):
        calls.append((argv, timeout))
        if argv[0] == 'qemu-img':
            return b'{"format":"qcow2"}'
        assert argv[0] == 'virt-ls'
        return ''
    monkeypatch.setattr(generator.subprocess, 'run', run)
    monkeypatch.setattr(generator.subprocess, 'check_output', output)
    lock = {'artifacts': {}, 'environments': {}}
    args = SimpleNamespace(validation_image=image, max_abi_attempts=1,
                           validation_timeout_seconds=validation_timeout)
    with pytest.raises(subprocess.TimeoutExpired):
        generator.validate_abi(ROOT, lock, {}, args)
    assert [argv[0] for argv, _ in calls] == ['qemu-img', 'qemu-img', 'virt-customize', 'virt-ls', 'virt-customize']
    assert [limit for _, limit in calls] == [timeout] * (len(calls) - 1) + [validation_timeout]
    assert image.is_file()
    assert not list(tmp_path.rglob('result.json'))
    tree = ast.parse(Path(generator.__file__).read_text())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess'
                and node.func.attr in {'run', 'check_output', 'check_call'}):
            assert any(keyword.arg == 'timeout' for keyword in node.keywords), node.lineno

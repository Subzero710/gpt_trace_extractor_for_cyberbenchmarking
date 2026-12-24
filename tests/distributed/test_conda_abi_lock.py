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


@pytest.mark.parametrize("historical", [False, True])
@pytest.mark.parametrize("lazy_ownership", [False, True])
def test_real_missing_symbol_drives_archive_exclusion(tmp_path, historical, lazy_ownership):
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
    files = {'consumer': consumer, 'provider-good': good/'libprovider.so.1',
             'provider-bad': bad/'libprovider.so.1'}
    identities = {name: hashlib.sha256(name.encode()).hexdigest() if lazy_ownership else name for name in files}
    if lazy_ownership:
        metadata = tmp_path / 'conda-meta'
        metadata.mkdir()
        artifacts, packages = {}, {}
        for name, path in files.items():
            sha = identities[name]
            record = {'name': name, 'version': '1', 'build': '0', 'sha256': sha,
                      'url': 'https://example.invalid/' + name + '-1-0.conda'}
            artifacts[sha] = record
            packages[abi.package_identity(record)] = sha
            (metadata / (name + '.json')).write_text(json.dumps({**record,
                'url': abi.archive_path(tmp_path, record).as_uri(),
                'files': [str(path.relative_to(tmp_path))]}))
        owners = abi.installed_owners(tmp_path, packages, tmp_path, artifacts)
    else:
        owners = {path: {identities[name]} for name, path in files.items()}
    consumer_sha, good_sha, bad_sha = (identities[name] for name in ('consumer', 'provider-good', 'provider-bad'))
    attempted = []
    def validate(candidate):
        folder = good if good_sha in candidate else bad
        abi.probe(loader, consumer, {'PATH': os.environ['PATH'], 'LD_LIBRARY_PATH': str(folder)}, owners)
    validate((consumer_sha, good_sha))
    if lazy_ownership:
        assert owners.owners is None
    def solve(excluded):
        attempted.append(excluded)
        assert excluded == {bad_sha}
        return (consumer_sha, good_sha)
    candidates = [(consumer_sha, good_sha)] if historical else []
    selected, conflicts = abi.search((consumer_sha, bad_sha), solve, validate, budget=3, historical=candidates)
    assert selected == tuple(sorted((consumer_sha, good_sha)))
    assert attempted == ([] if historical else [frozenset({bad_sha})])
    assert 'undefined symbol: required_symbol' in conflicts[0]['diagnostic']
    assert conflicts[0]['owners'][0] == bad_sha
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
    def unsatisfiable(_):
        raise abi.UnsatisfiableBranch('incompatible dependency constraints')
    with pytest.raises(RuntimeError, match='no validated historical') as caught:
        abi.search(('a',), unsatisfiable, validate, budget=2)
    report = json.loads(str(caught.value).split(': ', 1)[1])
    assert report['status'] == 'search frontier exhausted'
    assert report['branches'] == report['unsatisfiable'] == 1
    assert report['remaining_branches'] == 0
    assert report['last_unsatisfiable'] == {'excluded': ['a'], 'diagnostic': 'incompatible dependency constraints'}
    def infrastructure(_):
        raise OSError('disk error')
    with pytest.raises(OSError, match='disk error'):
        abi.search(('a',), lambda _: ('b',), infrastructure, budget=2)
    with pytest.raises(RuntimeError, match='excluded archive'):
        abi.search(('a',), lambda _: ('a',), validate, budget=2)


def test_budget_exhaustion_is_distinct_from_an_unsatisfiable_frontier():
    def validate(packages):
        raise abi.RelocationConflict(packages, 'observed relocation')
    with pytest.raises(RuntimeError, match='no validated historical') as caught:
        abi.search(('a', 'b'), lambda _: ('c',), validate, budget=1)
    report = json.loads(str(caught.value).split(': ', 1)[1])
    assert report['status'] == 'search budget reached'
    assert report['branches'] == report['budget'] == 1
    assert report['unsatisfiable'] == 0
    assert report['remaining_branches'] > 0
    assert report['relocation_rejections'] == 2
    assert report['last_conflict']['owners'] == ['c']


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


def exploration_fixture():
    artifacts = {}
    def package(name, version, build):
        payload = f'{name}-{version}-{build}'.encode()
        sha = hashlib.sha256(payload).hexdigest()
        artifacts[sha] = {'name': name, 'version': version, 'build': build, 'sha256': sha,
                          'url': 'https://conda.anaconda.org/conda-forge/linux-64/' + payload.decode() + '.tar.bz2',
                          'channel': 'https://conda.anaconda.org/conda-forge/linux-64', 'subdir': 'linux-64'}
        return sha
    python = package('python', '3.8.19', 'original')
    other_python = package('python', '3.8.20', 'other')
    consumer = package('consumer', '1', 'original')
    bad = package('provider', '1', 'without-symbol')
    good = package('provider', '1', 'with-symbol')
    def row(key, packages):
        return {'transactions': [{'key': key, 'python': '3.8', 'packages': packages}]}
    lock = {'schema': 1, 'kind': 'swe-gym-lite-conda-image-lock', 'artifacts': artifacts,
            'environments': {'first': row('first', [consumer, bad, python]),
                             'second': row('second', [consumer, good, python]),
                             'third': row('third', [other_python])}}
    return lock, python, other_python, consumer, bad, good


def test_fetch_exploration_reuses_abi_search_and_preserves_recipe_python_minor(tmp_path, monkeypatch):
    lock, python, other_python, consumer_sha, bad, good = exploration_fixture()
    wrong_minor = hashlib.sha256(b'other Python minor').hexdigest()
    lock['artifacts'][wrong_minor] = {**lock['artifacts'][other_python], 'sha256': wrong_minor, 'version': '3.9.20',
        'url': 'https://conda.anaconda.org/conda-forge/linux-64/python-3.9.20-other.tar.bz2'}
    original = copy.deepcopy(lock)
    source = tmp_path / 'consumer.c'
    source.write_text('extern int exported(void); int main(void) { return exported() != 1; }')
    paths = {}
    for sha, code in ((bad, 'int absent(void) { return 1; }'), (good, 'int exported(void) { return 1; }')):
        folder = tmp_path / sha; folder.mkdir()
        src = folder / 'provider.c'; src.write_text(code)
        library = folder / 'libfixture.so.1'
        subprocess.run(['gcc', '-shared', '-fPIC', '-Wl,-soname,' + library.name, str(src), '-o', str(library)], check=True)
        paths[sha] = library
    binary = tmp_path / 'consumer'
    subprocess.run(['gcc', str(source), '-L' + str(paths[good].parent), '-l:' + paths[good].name,
                    '-o', str(binary)], check=True)
    loader = re.search(r'Requesting program interpreter: (.*?)\]', subprocess.check_output(['readelf', '-l', str(binary)], text=True))[1]
    validated = []
    def validate(env, tx, packages):
        validated.append((env, set(packages)))
        if consumer_sha in packages:
            provider, = set(packages) & {bad, good}
            abi.probe(loader, binary, {'PATH': os.environ['PATH'], 'LD_LIBRARY_PATH': str(paths[provider].parent)},
                      {binary: {consumer_sha}, paths[provider]: {provider}})
    monkeypatch.setattr(abi, 'recipe_specs', lambda *args: (['official constraints'], ['conda-forge']))
    calls = []
    def make_solver(domain, original, specs, channels):
        assert python in domain and other_python in domain and wrong_minor not in domain
        assert specs == ['official constraints'] and channels == ['conda-forge']
        def solve(excluded):
            calls.append(excluded)
            assert excluded == {bad}
            return [consumer_sha, good, other_python]
        return solve
    monkeypatch.setattr(abi, 'make_solver', make_solver)
    monkeypatch.setattr(abi, 'historical_candidates', lambda *args: [])
    checkpoints = {}
    receipts = abi.explore_transactions(lock, {'first': []}, {'first': []}, validate=validate,
        catalogue=lambda: lock['artifacts'], budget=3, completed={}, checkpoint=checkpoints.__setitem__)
    assert lock == original and receipts == checkpoints
    assert calls == [frozenset({bad})]
    assert validated == [('first', {consumer_sha, bad, python}), ('second', {consumer_sha, good, python}),
                         ('third', {other_python}), ('first', {consumer_sha, good, other_python})]
    assert set(receipts['first']['validated']['packages']) == {consumer_sha, good, other_python}
    assert receipts['first']['conflicts'][0]['owners'][0] == bad
    assert 'undefined symbol: exported' in receipts['first']['conflicts'][0]['diagnostic']
    assert receipts['second']['validated'] == lock['environments']['second']['transactions'][0]
    assert receipts['third']['validated'] == lock['environments']['third']['transactions'][0]
    def never(*args):
        pytest.fail('certified exact-context transaction was repeated')
    assert abi.explore_transactions(lock, {}, {}, validate=never, catalogue=never, budget=3,
                                    completed=checkpoints, checkpoint=never) == receipts


def test_observed_closure_checks_recipe_channels_and_virtual_packages():
    from types import SimpleNamespace

    class Spec:
        def __init__(self, value):
            self.name, _, self.version = value.partition(' ')

        def match(self, record):
            return self.name == record.name and (not self.version or self.version == record.version)

    def record(name, version, *, channel='trusted', depends=(), constrains=()):
        return SimpleNamespace(name=name, version=version, channel=SimpleNamespace(canonical_name=channel),
                               depends=depends, constrains=constrains)

    python = record('python', '3.8')
    root = record('root', '1', depends=['__glibc 2.40'], constrains=['__archspec x86_64'])
    other = record('other', '2')
    virtual = {'__glibc': record('__glibc', '2.40'), '__archspec': record('__archspec', 'x86_64')}
    specs = [Spec('root 1'), Spec('python 3.8')]
    def matches(records, *, target=virtual, channels={'trusted'}, required=specs):
        return abi.matches_historical_candidate(records, required, channels, target, Spec)
    assert matches([python, root, other])
    assert not matches([python, other])
    assert not matches([record('python', '3.9'), root])
    assert not matches([python, root, record('other', '2', channel='foreign')])
    assert not matches([python, root], target={})
    assert not matches([python, root], target={**virtual, '__glibc': record('__glibc', '2.39')})
    assert not matches([python, root], target={**virtual, '__archspec': record('__archspec', 'aarch64')})
    assert matches([python, root], target={'__glibc': virtual['__glibc']})
    with pytest.raises(RuntimeError, match='duplicate package names'):
        matches([python, root, other, other])


def test_archive_metadata_disagreements_identify_exact_constraint():
    from types import SimpleNamespace

    class Spec:
        def __init__(self, value):
            self.name, _, self.version = value.partition(' ')

        def match(self, record):
            return self.name == record.name and (not self.version or self.version == record.version)

    def record(name, version, *, depends=(), constrains=()):
        return SimpleNamespace(name=name, version=version, sha256=name, depends=depends, constrains=constrains)
    consumer = record('consumer', '1', depends=['provider 2', 'missing', '__glibc 2.40'],
                      constrains=['optional 1', 'provider 2'])
    provider = record('provider', '1')
    virtual = {'__glibc': record('__glibc', '2.40')}
    conflicts = abi.archive_metadata_disagreements([consumer, provider], virtual, Spec)
    assert [(row['archive'], row['field'], row['requirement']) for row in conflicts] == [
        ('consumer', 'depends', 'provider 2'), ('consumer', 'depends', 'missing'),
        ('consumer', 'constrains', 'provider 2')]
    assert conflicts[1]['selected'] is None


def test_observed_candidates_preserve_root_set_and_source_identity():
    from types import SimpleNamespace

    class Spec:
        def __init__(self, value):
            self.name, _, self.version = value.partition(' ')

        def match(self, record):
            return self.name == record.name and (not self.version or self.version == record.version)

    channel = SimpleNamespace(canonical_name='trusted')
    def record(name, version):
        return SimpleNamespace(name=name, version=version, channel=channel, depends=(), constrains=())
    catalogue = {'python': record('python', '3.8'), 'old': record('root', '1'),
                 'good': record('root', '2'), 'extra': record('extra', '1'),
                 'wrong': record('root', '3')}
    def transaction(key, packages, python='3.8'):
        return {'key': key, 'python': python, 'packages': packages}
    original = transaction('original', ['python', 'old'])
    donor = transaction('donor', ['good', 'python'])
    sources = {'original': [original], 'donor': [donor], 'duplicate': [donor],
               'unrelated': [transaction('unrelated', ['good', 'python', 'extra'])],
               'wrong': [transaction('wrong', ['wrong', 'python'])],
               'other_minor': [transaction('other_minor', ['good', 'python'], '3.9')]}
    specs = [Spec('root'), Spec('python 3.8')]
    def source_specs(env, index, python):
        assert index == 0 and python == '3.8'
        if env == 'unrelated':
            return [*specs, Spec('extra')]
        if env == 'wrong':
            return [Spec('root 2'), specs[1]]
        return [Spec('root 2'), specs[1]]
    assert abi.observed_candidates(sources, original, catalogue, specs, {'trusted'}, {}, Spec, source_specs) == [('good', 'python')]
    with pytest.raises(RuntimeError, match='escaped the target catalogue'):
        abi.observed_candidates({'invalid': [transaction('invalid', ['python', 'unknown'])]},
                                original, catalogue, specs, {'trusted'}, {}, Spec, source_specs)


def test_search_historical_candidates_share_budget_and_require_replay():
    visited = []
    def validate(candidate):
        visited.append(candidate)
        if 'bad' in candidate:
            raise abi.RelocationConflict(['bad'], 'unresolved symbol')
    def never(_):
        pytest.fail('solver invoked before admitted historical candidates')
    original = ('bad', 'consumer', 'python')
    closer = ('bad', 'consumer', 'python-new')
    valid = ('good', 'consumer', 'python-new')
    with pytest.raises(RuntimeError, match='no validated historical') as caught:
        abi.search(original, never, validate, budget=1, historical=[valid, closer, closer, original])
    report = json.loads(str(caught.value).split(': ', 1)[1])
    assert report['historical_trials'] == report['branches'] == 1
    assert report['relocation_rejections'] == 2
    assert report['status'] == 'search budget reached'
    assert visited == [tuple(sorted(original)), tuple(sorted(closer))]
    visited.clear()
    selected, conflicts = abi.search(original, never, validate, budget=2, historical=[valid, closer])
    assert selected == tuple(sorted(valid))
    assert len(conflicts) == 2
    assert visited == [tuple(sorted(original)), tuple(sorted(closer)), tuple(sorted(valid))]


def test_exploration_validates_observed_candidate_in_requested_scope(monkeypatch):
    lock, python, other_python, consumer, bad, good = exploration_fixture()
    validated = []
    def validate(env, tx, packages):
        validated.append((env, tx['key'], set(packages)))
        if bad in packages:
            raise abi.RelocationConflict([bad, consumer], 'unresolved symbol')
    monkeypatch.setattr(abi, 'recipe_specs', lambda *args: (['constraints'], ['channels']))
    def candidates(source, tx, domain, specs, channels, recipes, post_specs):
        assert source is lock
        assert tx['key'] == 'first'
        assert specs == ['constraints'] and channels == ['channels']
        donor = source['environments']['second']['transactions'][0]
        assert set(donor['packages']) <= domain.keys()
        return [donor['packages']]
    monkeypatch.setattr(abi, 'historical_candidates', candidates)
    monkeypatch.setattr(abi, 'make_solver', lambda *args: pytest.fail('unnecessary solver invocation'))
    checkpoints = {}
    result = abi.explore_transactions(lock, {'first': []}, {'first': []}, validate=validate,
        catalogue=lambda: lock['artifacts'], budget=1, completed={}, checkpoint=checkpoints.__setitem__)
    assert result == checkpoints
    assert result['first']['original'] == lock['environments']['first']['transactions'][0]
    assert set(result['first']['validated']['packages']) == {python, consumer, good}
    assert validated[-1] == ('first', 'first', {python, consumer, good})
    assert result['first']['conflicts'][0]['owners'] == [bad, consumer]


def test_fetch_native_demands_precede_abi_search_and_keep_completed_receipts():
    lock, *_ = exploration_fixture()
    retained = {}
    def validate(env, tx, packages):
        if env == 'first':
            raise abi.MissingNativeLibraries({'soname:first.so': ['usr/lib/first.so']})
        if env == 'third':
            raise abi.MissingNativeLibraries({'soname:third.so': ['usr/lib/third.so']})
    with pytest.raises(abi.MissingNativeLibraries) as failure:
        abi.explore_transactions(lock, {}, {}, validate=validate,
            catalogue=lambda: pytest.fail('solver invoked before native closure'), budget=3,
            completed={}, checkpoint=retained.__setitem__)
    assert failure.value.requirements == {'soname:first.so': ['usr/lib/first.so'], 'soname:third.so': ['usr/lib/third.so']}
    assert set(retained) == {'second'}
    observed = []
    abi.explore_transactions(lock, {}, {}, validate=lambda env, *_: observed.append(env),
        catalogue=lambda: pytest.fail('valid originals were re-solved'), budget=3,
        completed=retained, checkpoint=retained.__setitem__)
    assert observed == ['first', 'third'] and set(retained) == {'first', 'second', 'third'}


def result_for(lock):
    return {'schema': 1, 'conda_version': 'conda 24.7.1',
            'target': {key: 'f'*64 for key in ('os_manifest_sha256','runtime_sha256','os_packages_sha256','validator_sha256')},
            'transactions': {tx['key']: {'original': copy.deepcopy(tx), 'validated': copy.deepcopy(tx), 'conflicts': []}
                             for env in lock['environments'].values() for tx in env['transactions']}}


@pytest.mark.parametrize('defect', ['changed-minor', 'foreign-owner', 'unproved-original', 'unknown', 'selected-rejected'])
def test_effective_lock_cannot_publish_unproved_transaction(defect):
    lock, python, other_python, consumer, bad, good = exploration_fixture()
    result = result_for(lock)
    receipt = result['transactions']['first']
    receipt['validated']['packages'] = [consumer, good, python]
    receipt['conflicts'] = [{'packages': [consumer, bad, python], 'owners': [bad], 'diagnostic': 'observed relocation'}]
    if defect == 'changed-minor':
        lock['artifacts'][other_python]['version'] = '3.9.20'
        receipt['validated']['packages'][-1] = other_python
    if defect == 'foreign-owner': receipt['conflicts'][0]['owners'] = [good]
    if defect == 'unproved-original': receipt['conflicts'] = []
    if defect == 'unknown': receipt['validated']['packages'][1] = 'a'*64
    if defect == 'selected-rejected': receipt['conflicts'][0]['packages'] = receipt['validated']['packages']
    with pytest.raises(RuntimeError):
        abi.effective_lock(lock, result)


def test_effective_lock_accepts_a_validated_historical_python_patch_change():
    lock, python, other_python, consumer, bad, good = exploration_fixture()
    result = result_for(lock)
    receipt = result['transactions']['first']
    receipt['validated']['packages'] = [consumer, good, other_python]
    receipt['conflicts'] = [{'packages': [consumer, bad, python], 'owners': [bad], 'diagnostic': 'observed relocation'}]
    selected = abi.effective_lock(lock, result)
    transaction = selected['environments']['first']['transactions'][0]
    assert transaction['python'] == lock['environments']['first']['transactions'][0]['python']
    assert abi.python_archive(selected['artifacts'], transaction['packages']) == other_python
    assert abi.python_archive(lock['artifacts'], lock['environments']['first']['transactions'][0]['packages']) == python


def test_verified_effective_pool_lock_is_the_runtime_input(tmp_path):
    lock, python, other_python, consumer, bad, good = exploration_fixture()
    source_root = tmp_path/'source'; pool_root = tmp_path/'pool'
    adapter = source_root/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    adapter.mkdir(parents=True)
    (source_root/'scripts').mkdir(); (source_root/'config').mkdir()
    (source_root/'config/preparation.toml').write_bytes((ROOT/'config/preparation.toml').read_bytes())
    (adapter/'conda-lock.json').write_text(json.dumps(lock))
    result = result_for(lock)
    receipt = result['transactions']['first']
    receipt['validated']['packages'] = [consumer, good, other_python]
    receipt['conflicts'] = [{'packages': [consumer, bad, python], 'owners': [bad], 'diagnostic': 'observed relocation'}]
    for key, path in [('runtime_sha256', adapter/'guest_runtime.py'), ('os_packages_sha256', adapter/'os_packages.py'),
                      ('validator_sha256', source_root/'scripts/conda_abi_lock.py')]:
        path.write_text(key)
        result['target'][key] = abi.digest(path)
    effective = abi.effective_lock(lock, result)
    inventory = {'conda_lock_sha256': abi.digest(adapter/'conda-lock.json'), 'files': [], 'objects': {}, 'url_index': {},
                 'conda_transactions': {env: [tx['key'] for tx in row['transactions']] for env, row in effective['environments'].items()},
                 'provenance': {'conda': {tx['key']: tx['packages'] for row in effective['environments'].values() for tx in row['transactions']}}}
    def write(name, data):
        path = pool_root/name; path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(data).encode(); path.write_bytes(raw)
        inventory['files'].append({'path': name, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        return inventory['files'][-1]
    apt = write('metadata/apt-closure.json', {'fixture': True})
    envelope = {'schema': 1, 'source_lock_sha256': inventory['conda_lock_sha256'], 'apt_closure_sha256': apt['sha256'], 'result': result}
    write(abi.ABI_RESULT, envelope); write(abi.EFFECTIVE_LOCK, effective)
    for row in effective['environments'].values():
        for tx in row['transactions']:
            write('metadata/conda-' + tx['key'] + '.json', [effective['artifacts'][sha] for sha in tx['packages']])
    for sha, record in effective['artifacts'].items():
        obj = {'path': f'objects/sha256/{sha[:2]}/{sha}', 'size': 1, 'sha256': sha}
        inventory['objects'][sha] = obj; inventory['files'].append(obj); inventory['url_index'][record['url']] = sha
    assert abi.verify_pool_lock(source_root, pool_root, inventory) == (pool_root/abi.EFFECTIVE_LOCK, effective)
    assert bad not in effective['artifacts'] and bad in lock['artifacts']
    before = copy.deepcopy(effective)
    result['target']['os_manifest_sha256'] = 'a'*64
    assert abi.effective_lock(lock, result) == before
    (pool_root/abi.EFFECTIVE_LOCK).write_text(json.dumps(lock))
    with pytest.raises(RuntimeError, match='evidence changed'):
        abi.verify_pool_lock(source_root, pool_root, inventory)


def test_abi_probe_reports_real_missing_soname_without_rejecting_archive(tmp_path):
    good = tmp_path/'libfixture.so.1'
    source = tmp_path/'library.c'; source.write_text('int fixture(void) { return 1; }')
    subprocess.run(['gcc','-shared','-fPIC','-Wl,-soname,'+good.name,str(source),'-o',str(good)], check=True)
    source = tmp_path/'program.c'; source.write_text('extern int fixture(void); int main(void) { return fixture(); }')
    program = tmp_path/'program'
    subprocess.run(['gcc',str(source),'-L'+str(tmp_path),'-l:'+good.name,'-o',str(program)], check=True)
    loader = re.search(r'Requesting program interpreter: (.*?)\]',subprocess.check_output(['readelf','-l',str(program)],text=True))[1]
    good.unlink()
    demand = {'soname:libfixture.so.1': ['usr/lib/libfixture.so.1']}
    calls = []
    def observed(*args, **kwargs):
        calls.append((args, kwargs)); return demand
    assert abi.probe(loader, program, {'PATH': os.environ['PATH'], 'LD_LIBRARY_PATH': str(tmp_path)},
                     {program: {'consumer'}}, missing_probe=observed, search_paths=True) == demand
    assert len(calls) == 1


@pytest.mark.parametrize('cached', [True, False])
def test_conda_exploration_acquires_only_demanded_archives(tmp_path, monkeypatch, cached):
    import io
    import time
    import distributed
    import superbench_pool as pool

    lock, *_ = exploration_fixture()
    stage = tmp_path / 'stage'
    (stage / 'downloads').mkdir(parents=True)
    (stage / 'metadata').mkdir()
    candidate = pool.Pool(stage)
    candidate.conda_lock = lock
    payloads = {row['url']: '-'.join(row[key] for key in ('name', 'version', 'build')).encode()
                for row in lock['artifacts'].values()}
    for sha, row in lock['artifacts'].items():
        if cached or sha != next(iter(lock['artifacts'])):
            path = candidate.objects / sha[:2] / sha
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(payloads[row['url']])
    measured = []
    def length(url):
        measured.append(url)
        return len(payloads[url])
    transferred = []
    def transfer(url, path, *, sha, on_block):
        transferred.append(url)
        data = payloads[url]
        assert hashlib.sha256(data).hexdigest() == sha
        path.write_bytes(data)
        on_block(len(data))
        return sha
    monkeypatch.setattr(pool, '_archive_content_length', length)
    monkeypatch.setattr(pool, 'fetch', transfer)
    progress = pool._PoolProgress(io.StringIO(), tty=False, interval=1,
        progress_path=stage / 'metadata/fetch-progress.json', operation_id='a'*64)
    bar = distributed._FetchBar(io.StringIO(), window_seconds=2)
    snapshots = []
    original_publish = progress._publish_snapshot
    def publish(*args, **kwargs):
        original_publish(*args, **kwargs)
        current = progress.last_snapshot_value
        if current != (snapshots[-1] if snapshots else None):
            bar._observe(current, time.monotonic())
            snapshots.append(current)
    monkeypatch.setattr(progress, '_publish_snapshot', publish)
    monkeypatch.setattr(pool, '_POOL_PROGRESS', progress)
    from types import SimpleNamespace
    class GuestReached(Exception):
        pass
    requested = [next(iter(lock['artifacts']))]
    def run(argv, runtime, **kwargs):
        assert not measured and not transferred and not candidate.links
        assert runtime['_conda_archive_resolver'](requested) == requested
        assert runtime['_conda_archive_resolver'](requested) == requested
        raise GuestReached()
    runtime = {'root': tmp_path / 'native'}
    runtime['root'].mkdir()
    identities = {tx['key']: hashlib.sha256(json.dumps(tx, sort_keys=True).encode()).hexdigest()
                  for env in lock['environments'].values() for tx in env['transactions']}
    monkeypatch.setattr(pool, '_conda_abi_checkpoint_context', lambda *args: ({'budget': 3}, identities))
    monkeypatch.setattr(pool, '_native_bootstrap', lambda *args: None)
    monkeypatch.setattr(pool, '_ensure_metadata_apt', lambda *args: None)
    candidate.checkpoint_sources = ()
    candidate.native_guest = SimpleNamespace(run=run)
    with pytest.raises(GuestReached):
        pool._explore_conda_abi(candidate, 'b'*64, {}, {}, runtime)
    counts = [row['completed'] for row in snapshots if row['stage'] == 'Conda probe archives size discovery']
    assert counts == [0, 1]
    expected = [] if cached else [lock['artifacts'][requested[0]]['url']]
    assert measured == transferred == expected
    assert set(candidate.links) == set(requested)


def test_discover_conda_records_missing_archives_without_fetching(tmp_path, monkeypatch):
    import superbench_pool as pool
    lock, *_ = exploration_fixture()
    stage = tmp_path / 'stage'
    (stage / 'downloads').mkdir(parents=True)
    (stage / 'metadata').mkdir()
    candidate = pool.Pool(stage)
    sizes = {row['url']: len('-'.join(row[key] for key in ('name', 'version', 'build')).encode())
             for row in lock['artifacts'].values()}
    monkeypatch.setattr(pool, '_archive_content_length', sizes.__getitem__)
    monkeypatch.setattr(pool, 'fetch', lambda *args, **kwargs: pytest.fail('archive body acquired during discovery'))
    plans, _ = pool.discover_locked_conda(candidate, lock)
    assert plans == {env: [tx['key'] for tx in row['transactions']] for env, row in lock['environments'].items()}
    assert not candidate.links
    planned = json.loads((stage / 'metadata/conda-acquisition.json').read_bytes())
    projected = pool.project_conda_inventory({'objects': {}, 'files': [], 'url_index': {}, 'provenance': {}}, planned)
    assert set(projected['objects']) == set(lock['artifacts'])
    assert projected['provenance']['conda'] == {tx['key']: sorted(tx['packages'])
            for row in lock['environments'].values() for tx in row['transactions']}
    assert all(row['size'] == sizes[lock['artifacts'][sha]['url']] for sha, row in projected['objects'].items())


def test_complete_abi_receipts_do_not_acquire_historical_archives(tmp_path, monkeypatch):
    import superbench_pool as pool
    from types import SimpleNamespace
    lock, *_ = exploration_fixture()
    stage = tmp_path / 'stage'
    (stage / 'metadata').mkdir(parents=True)
    candidate = pool.Pool(stage)
    candidate.conda_lock = lock
    retained = tmp_path / 'retained'
    receipts = retained / 'metadata/conda-abi-checkpoints'
    receipts.mkdir(parents=True)
    result = result_for(lock)
    identities = {key: hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                  for key, row in result['transactions'].items()}
    for key, identity in identities.items():
        (receipts / (identity + '.json')).write_text(json.dumps({'identity': identity, 'receipt': result['transactions'][key]}))
    candidate.checkpoint_sources = (retained,)
    runtime = {'root': tmp_path / 'native', 'prefixes': {}}
    runtime['root'].mkdir()
    monkeypatch.setattr(pool, '_conda_abi_checkpoint_context', lambda *args: ({'budget': 3}, identities))
    monkeypatch.setattr(pool, '_native_bootstrap', lambda *args: None)
    monkeypatch.setattr(pool, '_ensure_metadata_apt', lambda *args: None)
    monkeypatch.setattr(pool, '_locked_conda_volume', lambda *args: pytest.fail('historical archive acquisition with complete receipts'))
    def run(paths, *_args, **_kwargs):
        assert json.loads(paths[0].read_bytes())['completed'] == result['transactions']
        return json.dumps({'result': result, 'materialized': []})
    candidate.native_guest = SimpleNamespace(run=run)
    (stage / 'metadata/apt-closure.json').write_text('{}')
    assert pool._explore_conda_abi(candidate, 'b'*64, {}, {}, runtime) == abi.effective_lock(lock, result)
    assert not candidate.links


def test_installed_archive_ownership_is_lazy_and_preserves_aliases(tmp_path):
    import contextlib

    prefix = tmp_path / 'prefix'
    metadata = prefix / 'conda-meta'
    metadata.mkdir(parents=True)
    library = prefix / 'lib'
    library.mkdir()
    target = library / 'libfixture.so.1'
    target.write_bytes(b'fixture')
    (library / 'alias.so').symlink_to(target.name)
    (prefix / 'lib-alias').symlink_to(library.name, target_is_directory=True)
    outside = tmp_path / 'outside.so'
    outside.write_bytes(b'external')
    (library / 'external.so').symlink_to(outside)
    (library / 'missing.so').symlink_to('absent.so')
    packages, artifacts = {}, {}
    for name, files in (
        ('consumer', ['lib/libfixture.so.1', 'lib/missing.so', 'lib/external.so', 'lib']),
        ('provider', ['lib/alias.so', 'lib-alias/libfixture.so.1']),
    ):
        sha = hashlib.sha256(name.encode()).hexdigest()
        record = {'name': name, 'version': '1', 'build': '0', 'sha256': sha,
                  'url': 'https://example.invalid/' + name + '-1-0.conda'}
        artifacts[sha] = record
        packages[abi.package_identity(record)] = sha
        (metadata / (name + '.json')).write_text(json.dumps({**record,
            'url': abi.archive_path(tmp_path, record).as_uri(), 'files': files}))
    operations = []

    @contextlib.contextmanager
    def observe(label):
        operations.append(label)
        yield

    owners = abi.installed_owners(prefix, packages, tmp_path, artifacts, observe=observe)
    assert len(operations) == len(packages)
    assert all(label.startswith('Conda installed archive receipt ') for label in operations)
    # A successful loader probe never needs the physical ownership index.
    def loader(*args, **kwargs):
        return subprocess.CompletedProcess(args, 0, stdout='fixture loader output', stderr='')
    assert abi.probe('/loader', target, {}, owners, run_command=loader) == {}
    assert len(operations) == len(packages)
    assert owners.get(target) == set(packages.values())
    assert any(label.startswith('Conda ownership directory ') and str(library) in label for label in operations)
    count = len(operations)
    assert owners.get(outside, ()) == ()
    assert owners.get(library, ()) == ()
    assert owners.get(library / 'missing.so', ()) == ()
    assert len(operations) == count


@pytest.mark.parametrize('defect', ['origin', 'sha256', 'missing', 'duplicate', 'foreign', 'files'])
def test_installed_archive_receipts_remain_eager_and_fail_closed(tmp_path, defect):
    prefix = tmp_path / 'prefix'
    metadata = prefix / 'conda-meta'
    metadata.mkdir(parents=True)
    sha = hashlib.sha256(b'fixture').hexdigest()
    record = {'name': 'fixture', 'version': '1', 'build': '0', 'sha256': sha,
              'url': 'https://example.invalid/fixture-1-0.conda'}
    packages = {abi.package_identity(record): sha}
    installed = {**record, 'url': abi.archive_path(tmp_path, record).as_uri(), 'files': []}
    if defect == 'origin':
        installed['url'] = (tmp_path / 'foreign.conda').as_uri()
    elif defect == 'sha256':
        installed['sha256'] = hashlib.sha256(b'foreign').hexdigest()
    elif defect == 'foreign':
        installed['name'] = 'foreign'
    elif defect == 'files':
        installed['files'] = 'not a file list'
    if defect != 'missing':
        (metadata / 'fixture.json').write_text(json.dumps(installed))
    if defect == 'duplicate':
        (metadata / 'duplicate.json').write_text(json.dumps(installed))
    with pytest.raises(RuntimeError, match='installed Conda|exact archive replay'):
        abi.installed_owners(prefix, packages, tmp_path, {sha: record})

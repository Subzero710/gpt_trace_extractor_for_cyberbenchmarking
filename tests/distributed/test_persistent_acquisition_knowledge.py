"""Exercise the durable corpus and signed APT views without network or a VM."""
from __future__ import annotations

import contextlib
import datetime
import email.utils
import gzip
import hashlib
import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


apt = load('apt_metadata')
native = load('native_requirements')
pool_module = load('superbench_pool')


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def signed_repository(tmp_path):
    home = tmp_path / 'gnupg'
    home.mkdir(mode=0o700)
    command = ['gpg', '--homedir', str(home), '--batch', '--passphrase', '']
    subprocess.run([*command, '--quick-generate-key', 'Fixture <fixture@example.invalid>',
                    'ed25519', 'sign', '0'], check=True, capture_output=True)
    listing = subprocess.check_output([*command, '--with-colons', '--list-keys'], text=True)
    fingerprint, = [line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:')]
    ring = tmp_path / 'fixture.gpg'
    ring.write_bytes(subprocess.check_output([*command, '--export']))
    uri, suite = 'https://fixture.invalid/repo', 'stable'
    prefix = 'fixture.invalid_repo_dists_stable_'
    components = ['main', 'extra']
    packages = {}
    for component in components:
        data = (f'Package: fixture-{component}\nVersion: 1.0\nArchitecture: amd64\n'
                f'Maintainer: Fixture <fixture@example.invalid>\nDescription: fixture {component}\n'
                f'Filename: pool/{component}/fixture.deb\nSize: 10\nSHA256: {sha(b"0123456789")}\n\n').encode()
        packages[component] = (data, gzip.compress(data, mtime=0))
    def release(path, *, date=None, expires=None):
        now = datetime.datetime.now(datetime.timezone.utc)
        date = now - datetime.timedelta(minutes=1) if date is None else date
        rows = ['Origin: Fixture', 'Label: Fixture', 'Suite: ' + suite, 'Codename: ' + suite,
                'Date: ' + email.utils.format_datetime(date), 'Architectures: amd64',
                'Components: ' + ' '.join(components)]
        if expires is not None:
            rows.append('Valid-Until: ' + email.utils.format_datetime(expires))
        rows.append('SHA256:')
        for component, (plain, zipped) in packages.items():
            name = component + '/binary-amd64/Packages'
            for ext, raw in (('', plain), ('.gz', zipped)):
                rows.append(f' {sha(raw)} {len(raw)} {name}{ext}')
        plain = tmp_path / 'Release'
        plain.write_text('\n'.join(rows) + '\n')
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([*command, '--yes', '--clearsign', '--output', str(path), str(plain)],
                       check=True, capture_output=True)
    yield dict(uri=uri, suite=suite, components=components, architecture='amd64', ring=ring,
               fingerprint=fingerprint, prefix=prefix, packages=packages, release=release)
    subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'all'], check=False, capture_output=True)


def make_cache(tmp_path, retained, fetch):
    objects = tmp_path/'knowledge/objects/sha256'
    return apt.AptMetadata(tmp_path/'knowledge/apt', objects=objects,
                           retained=retained, timeout=30, cadence=1, release_limit=1024**2,
                           authenticate=lambda ring, path, fpr: native.authenticated_release(ring, path, fpr).decode(),
                           fetch=fetch, operation=lambda label: contextlib.nullcontext(),
                           terminate=lambda proc: (proc.kill(), proc.wait()),
                           materialize=lambda identity, dest: os.link(objects/identity[:2]/identity, dest))


def prepare(cache, stage, repo):
    lists = stage/'apt/lists'
    cache.prepare(lists, **{k: repo[k] for k in ('uri', 'suite', 'components', 'architecture', 'ring', 'fingerprint')})
    return lists


def forbidden(*args, **kwargs):
    pytest.fail('previously acquired metadata must not be downloaded')


def test_signed_legacy_lists_are_imported_once_then_resolved_without_old_stages(tmp_path, signed_repository):
    repo = signed_repository
    old = tmp_path/'old-operation'
    lists = old/'apt/lists'
    repo['release'](lists/(repo['prefix']+'InRelease'))
    for component, (_, zipped) in repo['packages'].items():
        (lists/(repo['prefix']+component+'_binary-amd64_Packages.gz')).write_bytes(zipped)
    shutil.copyfile(repo['ring'], old/'apt/kali.gpg')
    cache = make_cache(tmp_path, [old], forbidden)
    def validate(path):
        output = subprocess.check_output(['gpg', '--show-keys', '--with-colons', str(path)], text=True)
        assert repo['fingerprint'] in output
    stage = tmp_path/'new-operation'
    (stage/'apt').mkdir(parents=True)
    cache.keyring(stage/'apt/kali.gpg', url=repo['uri']+'/key', fingerprint=repo['fingerprint'],
                  validate=validate, acquire=forbidden)
    prepare(cache, stage, repo)
    shutil.rmtree(old)
    shutil.rmtree(stage)
    # No operation ID or surviving donor is needed now.
    stage = tmp_path/'another-operation'
    (stage/'apt').mkdir(parents=True)
    cache = make_cache(tmp_path, [], forbidden)
    cache.keyring(stage/'apt/kali.gpg', url=repo['uri']+'/key', fingerprint=repo['fingerprint'],
                  validate=validate, acquire=forbidden)
    lists = prepare(cache, stage, repo)
    for component, (plain, _) in repo['packages'].items():
        assert (lists/(repo['prefix']+component+'_binary-amd64_Packages')).read_bytes() == plain
        assert (lists/(repo['prefix']+component+'_binary-amd64_Packages')).samefile(cache._object(sha(plain)))
    # Real APT consumes the independently authenticated local list view.
    sources = stage/'sources.list'
    sources.write_text(f"deb [arch=amd64 signed-by={stage/'apt/kali.gpg'}] {repo['uri']} {repo['suite']} {' '.join(repo['components'])}\n")
    status = stage/'status'
    status.touch()
    opts = ['-o', 'Dir::Etc::sourcelist='+str(sources), '-o', 'Dir::Etc::sourceparts=-',
            '-o', 'Dir::State::Lists='+str(lists), '-o', 'Dir::State::status='+str(status),
            '-o', 'APT::Architecture=amd64', '-o', 'APT::Architectures=amd64',
            '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=']
    result = subprocess.check_output(['apt-cache', *opts, 'policy', 'fixture-main', 'fixture-extra'], text=True)
    assert result.count('Candidate: 1.0') == 2
    result = subprocess.check_output(['apt-get', *opts, '-o', 'Acquire::ForceHash=SHA256',
                                      '--print-uris', '--download-only', '-y', 'install', 'fixture-main'], text=True)
    assert 'SHA256:'+sha(b'0123456789') in result


def test_only_missing_signed_index_bytes_are_transferred(tmp_path, signed_repository):
    repo = signed_repository
    old = tmp_path/'interrupted'
    lists = old/'apt/lists/partial'
    repo['release'](lists/(repo['prefix']+'InRelease'))
    plain, zipped = repo['packages']['main']
    (lists/(repo['prefix']+'main_binary-amd64_Packages.gz')).write_bytes(zipped)
    plain, zipped = repo['packages']['extra']
    offset = len(zipped)-3
    (lists/(repo['prefix']+'extra_binary-amd64_Packages.gz')).write_bytes(zipped[:offset])
    calls = []
    def fetch(url, path, *, sha, limit):
        assert path.read_bytes() == zipped[:offset]
        assert sha == hashlib.sha256(zipped).hexdigest() and limit == len(zipped)
        assert url.endswith('extra/binary-amd64/Packages.gz')
        calls.append(limit-offset)
        with path.open('ab') as stream:
            stream.write(zipped[offset:])
    prepare(make_cache(tmp_path, [old], fetch), tmp_path/'next', repo)
    assert calls == [3]
    shutil.rmtree(old)
    prepare(make_cache(tmp_path, [], forbidden), tmp_path/'later', repo)


def test_corrupt_persistent_index_is_not_silently_refetched(tmp_path, signed_repository):
    repo = signed_repository
    stage = tmp_path/'previous'
    lists = stage/'apt/lists'
    repo['release'](lists/(repo['prefix']+'InRelease'))
    for component, (plain, _) in repo['packages'].items():
        (lists/(repo['prefix']+component+'_binary-amd64_Packages')).write_bytes(plain)
    cache = make_cache(tmp_path, [stage], forbidden)
    prepare(cache, tmp_path/'first', repo)
    plain, _ = repo['packages']['main']
    obj = cache._object(sha(plain))
    obj.chmod(0o600)
    obj.write_bytes(b'corrupted')
    with pytest.raises(RuntimeError, match='corrupt persistent APT metadata'):
        prepare(make_cache(tmp_path, [], forbidden), tmp_path/'second', repo)


def test_complete_object_survives_failed_stage_and_new_operation(tmp_path, monkeypatch):
    corpus = tmp_path/'knowledge/objects/sha256'
    first = pool_module.Pool(tmp_path/'first', knowledge_objects=corpus)
    source = first.stage/'archive'
    source.write_bytes(b'completed before interruption')
    identity = first.put(source, 'python', 'fixture', durable=True)
    stored = corpus/identity[:2]/identity
    assert stored.samefile(source)
    shutil.rmtree(first.stage)
    second = pool_module.Pool(tmp_path/'second', knowledge_objects=corpus)
    monkeypatch.setattr(pool_module, 'fetch', forbidden)
    assert second.download('https://fixture.invalid/object', 'python', 'another-recipe', sha=identity) == identity
    assert (second.objects/identity[:2]/identity).samefile(stored)


def test_adopt_all_completed_corpora_without_complete_manifests(tmp_path):
    from gpt_trace_transport.object_store import ObjectStore
    store = ObjectStore(tmp_path)
    objects = []
    for name in ('failed-one', 'failed-two'):
        raw = name.encode()
        identity = sha(raw)
        corpus = tmp_path/name/'objects/sha256'
        source = corpus/identity[:2]/identity
        source.parent.mkdir(parents=True)
        source.write_bytes(raw)
        assert store.retain_completed(corpus, producer_uid=os.geteuid()) == set()
        objects.append((source, identity))
    for source, identity in objects:
        assert store.find(identity).samefile(source)
        assert store.find_checksum('sha512', hashlib.sha512(source.read_bytes()).hexdigest()).samefile(source)
    corpus = tmp_path/'corrupt/objects/sha256'
    identity = sha(b'expected')
    source = corpus/identity[:2]/identity
    source.parent.mkdir(parents=True)
    source.write_bytes(b'wrong')
    assert store.retain_completed(corpus, producer_uid=os.geteuid()) == {identity}
    assert store.find(identity) is None and source.read_bytes() == b'wrong'

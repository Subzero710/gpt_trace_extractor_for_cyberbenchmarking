import base64
import hashlib
import io
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
import httpx

import native_guest_broker
import superbench_pool
from gpt_trace_transport.object_store import ObjectStore
from gpt_trace_transport.local_templates import acquire_locked_objects
from gpt_trace_transport import local_templates
from gpt_trace_runner.superbench.adapters.swe_gym import source as swe_source
from gpt_trace_runner.superbench.adapters._hub_artifacts import fetch_artifact


def _immutable(path, payload):
    path.write_bytes(payload)
    path.chmod(0o444)
    return hashlib.sha256(payload).hexdigest()


def test_publishes_one_inode_and_checks_content_before_reuse(tmp_path):
    store = ObjectStore(tmp_path)
    source = tmp_path / 'archive'
    payload = b'authenticated archive'
    sha = _immutable(source, payload)
    assert store.find(sha) is None
    with ThreadPoolExecutor(max_workers=2) as workers:
        first, second = [workers.submit(store.publish, source, sha) for _ in range(2)]
        stored = first.result()
        assert stored == second.result()

    assert stored.samefile(source)
    assert store.find(sha, size=len(payload)) == stored
    with pytest.raises(ValueError, match='authenticated identity'):
        store.find(sha, size=len(payload) + 1)

    # Replace the store entry with distinct read-only bytes to test corruption.
    stored.unlink()
    _immutable(stored, payload[::-1])
    with pytest.raises(ValueError, match='authenticated identity'):
        store.find(sha)
    assert source.read_bytes() == payload
    assert stored.read_bytes() == payload[::-1]


def test_lookup_reuses_public_objects_before_https(tmp_path, monkeypatch):
    store = ObjectStore(tmp_path)
    source = tmp_path / 'verified'
    payload = b'shared signed archive'
    sha = _immutable(source, payload)
    checksum = hashlib.sha512(payload).digest()
    canonical = store.publish(source, sha, checksums=(('sha512', checksum.hex()),))
    stage = tmp_path / 'stage'
    stage.mkdir(mode=0o700)
    scope = native_guest_broker.SealedCasLinks.__new__(native_guest_broker.SealedCasLinks)
    scope.stage, scope.uid, scope.store, scope.admitted = stage, os.geteuid(), store, {}
    pool = superbench_pool.Pool(stage, sealed_links='links.sock')
    monkeypatch.setattr(pool, '_cas_request', scope.handle)
    monkeypatch.setattr(superbench_pool, 'fetch', lambda *args, **kwargs: pytest.fail('network transfer'))
    try:
        integrity = 'sha512-' + base64.b64encode(checksum).decode()
        assert pool.download('https://example.test/first', 'test', 'first', sri=integrity) == sha
        assert pool.download('https://example.test/second', 'test', 'second', sha=sha) == sha
        assert set(pool.provenance['test']) == {'first', 'second'}
        assert (pool.objects / sha[:2] / sha).samefile(canonical)
        assert not pool.available(hashlib.sha256(b'missing').hexdigest())
    finally:
        pool._pip_cache_context.cleanup()


def test_locked_worker_only_transfers_unsatisfied_objects(tmp_path):
    local = b'local'
    absent = b'remote'
    local_sha, absent_sha = (hashlib.sha256(payload).hexdigest() for payload in (local, absent))
    plan = {
        'remaining_bytes': len(local) + len(absent),
        'transfers': {
            local_sha: {'size': len(local), 'url': 'https://example.test/local'},
            absent_sha: {'size': len(absent), 'url': 'https://example.test/remote'},
        },
    }
    calls = []

    def transfer(url, path, *, sha, limit):
        calls.append((url, sha, limit))
        path.write_bytes(absent)

    acquire_locked_objects(plan, tmp_path, transfer, satisfied=[local_sha])

    assert calls == [('https://example.test/remote', absent_sha, len(absent))]
    with pytest.raises(ValueError, match='differ from the locked plan'):
        acquire_locked_objects(plan, tmp_path, transfer, satisfied=['invalid'])


def test_pinned_source_resumes_and_reuses_the_same_inode(tmp_path, monkeypatch):
    payload = b'authenticated dataset bytes'
    prefix = payload[:6]
    sha = hashlib.sha256(payload).hexdigest()
    monkeypatch.setitem(swe_source.PINS, 'parquet_sha256', sha)
    monkeypatch.setattr(swe_source, 'read_rows', lambda root: (root / swe_source.PARQUET).read_bytes())
    first = tmp_path / 'first'
    first.mkdir()
    (first / swe_source.PARQUET).with_suffix('.part').write_bytes(prefix)
    calls = []

    def response(request, *, timeout):
        calls.append(request.get_header('Range'))
        remote = io.BytesIO(payload[len(prefix):])
        remote.status = 206
        remote.geturl = lambda: request.full_url
        remote.headers = {'Content-Length': str(len(payload) - len(prefix)),
                          'Content-Range': f'bytes {len(prefix)}-{len(payload) - 1}/{len(payload)}'}
        return remote

    monkeypatch.setattr(swe_source.urllib.request, 'urlopen', response)
    second = tmp_path / 'second'
    swe_source.fetch(first)
    swe_source.fetch(second)

    assert calls == [f'bytes={len(prefix)}-']
    assert (first / swe_source.PARQUET).read_bytes() == payload
    assert (second / swe_source.PARQUET).samefile(first / swe_source.PARQUET)


def test_hub_authenticates_the_remote_blob_before_reusing_local_bytes(tmp_path):
    payload = b'fixture source'
    original = tmp_path / 'already-present'
    sha = _immutable(original, payload)
    canonical = ObjectStore(tmp_path).publish(original, sha)
    revision = 'a' * 40
    requests = []

    def server(request):
        requests.append(request.method)
        assert request.method == 'HEAD'
        assert request.headers['Authorization'] == 'Bearer fixture'
        return httpx.Response(200, headers={'X-Repo-Commit': revision,
                                           'ETag': f'"{sha}"', 'Content-Length': str(len(payload))})

    url = f'https://example.test/resolve/{revision}/fixture'
    destination = tmp_path / 'adapter' / 'fixture'
    with httpx.Client(transport=httpx.MockTransport(server)) as client:
        assert fetch_artifact(tmp_path, destination, url=url, revision=revision, client=client,
                              authorization=lambda: 'Bearer fixture').samefile(canonical)
        assert fetch_artifact(tmp_path, destination, url=url, revision=revision, client=client,
                              authorization=lambda: pytest.fail('previous source receipt ignored')).samefile(canonical)

    assert requests == ['HEAD']


def test_hub_resumes_a_pinned_git_blob(tmp_path):
    payload = b'fixture file bytes'
    revision = 'b' * 40
    token = hashlib.sha1(f'blob {len(payload)}\0'.encode() + payload, usedforsecurity=False).hexdigest()
    url = f'https://example.test/resolve/{revision}/fixture'
    destination = tmp_path / 'fixture'
    prefix = payload[:8]
    destination.with_suffix('.part').write_bytes(prefix)
    requests = []

    def server(request):
        requests.append(request.method)
        if request.method == 'HEAD':
            return httpx.Response(200, headers={'X-Repo-Commit': revision,
                                               'ETag': token, 'Content-Length': str(len(payload))})
        assert request.headers['Range'] == f'bytes={len(prefix)}-'
        return httpx.Response(206, stream=httpx.ByteStream(payload[len(prefix):]),
                              headers={'Content-Range': f'bytes {len(prefix)}-{len(payload) - 1}/{len(payload)}'})

    with httpx.Client(transport=httpx.MockTransport(server)) as client:
        fetch_artifact(tmp_path, destination, url=url, revision=revision, client=client,
                       authorization=lambda: 'Bearer fixture')

    assert destination.read_bytes() == payload
    assert requests == ['HEAD', 'GET']
    assert not destination.with_suffix('.part').exists()


def test_seeded_git_objects_use_the_store_and_keep_refs_private(tmp_path, monkeypatch):
    donor = tmp_path / 'donor'
    bare = donor / 'git' / 'owner_project.git'
    bare.parent.mkdir(parents=True)
    subprocess.run(['git', 'init', '--bare', '--quiet', str(bare)], check=True)
    payload = b'fixture git blob'
    oid = subprocess.check_output(['git', '--git-dir', str(bare), 'hash-object', '-w', '--stdin'],
                                  input=payload).decode().strip()
    loose = bare / 'objects' / oid[:2] / oid[2:]
    records = []
    for path in bare.rglob('*'):
        if path.is_file():
            path.chmod(0o444)
            records.append({'path': path.relative_to(donor).as_posix(), 'size': path.stat().st_size,
                            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    safe = local_templates.safe
    monkeypatch.setattr(local_templates, 'safe', lambda path, **kwargs: safe(path, owner=os.geteuid(), **kwargs))
    account = SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())
    store = ObjectStore(tmp_path)
    stage = tmp_path / 'stage'
    stage.mkdir()
    native_guest_broker.seed_sealed_cas(stage, donor, {'objects': {}, 'files': records}, account, store)
    seeded = stage / bare.relative_to(donor)
    copied = seeded / loose.relative_to(bare)
    found = store.find(hashlib.sha256(loose.read_bytes()).hexdigest())

    assert copied.samefile(found)
    assert subprocess.check_output(['git', '--git-dir', str(seeded), 'cat-file', 'blob', oid]) == payload
    assert not (seeded / 'HEAD').samefile(bare / 'HEAD')


@pytest.mark.skipif(os.geteuid() != 0, reason='sealed APT fixture requires a root-owned inode')
def test_apt_archive_reuses_the_sealed_inode(tmp_path):
    pool = superbench_pool.Pool(tmp_path / 'stage')
    payload = b'fixture signed archive'
    sha = hashlib.sha256(payload).hexdigest()
    source = pool.objects / sha[:2] / sha
    source.parent.mkdir()
    _immutable(source, payload)
    archive_name = 'fixture_1_all.deb'
    archive = pool.stage / 'apt' / 'archives' / archive_name
    try:
        assert superbench_pool._reuse_signed_apt_artifact(pool, sha, len(payload), archive, archive_name=archive_name)
        assert archive.samefile(source)
        assert archive.stat().st_mode & 0o222 == 0
    finally:
        pool._pip_cache_context.cleanup()


def test_fetch_promotes_complete_partial_without_network(tmp_path, monkeypatch):
    raw = b'already downloaded but not yet published'
    sha = hashlib.sha256(raw).hexdigest()
    path = tmp_path / 'archive.part'
    path.write_bytes(raw)
    monkeypatch.setattr(superbench_pool, '_open_https', lambda *args, **kwargs: pytest.fail('network transfer'))
    assert superbench_pool.fetch('https://example.test/immutable', path, sha=sha) == sha
    assert path.read_bytes() == raw

"""Registry size discovery must use a bounded range, not a full download."""
from __future__ import annotations

import base64
import hashlib

import pytest
import superbench_pool as pool


def integrity(body):
    return 'sha512-' + base64.b64encode(hashlib.sha512(body).digest()).decode('ascii')


class Response:
    def __init__(self, url, status, headers):
        self.url = url
        self.status = status
        self.headers = headers
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def read(self, *_):
        pytest.fail('archive body read during size discovery')


def test_seal_sri_discovery_uses_range_without_head_length(tmp_path, monkeypatch):
    body = b'fixture registry archive'
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    stage = tmp_path / 'stage'
    (stage / 'metadata').mkdir(parents=True)
    candidate = pool.Pool(stage)
    responses = []
    requests = []

    def open_https(request, **kwargs):
        requests.append(request)
        if request.get_method() == 'HEAD':
            response = Response(url, 200, {'Accept-Ranges': 'bytes'})
        else:
            assert request.get_method() == 'GET'
            assert request.get_header('Range') == 'bytes=0-0'
            assert request.get_header('Accept-encoding') == 'identity'
            response = Response(url, 206, {'Content-Range': f'bytes 0-0/{len(body)}',
                                           'Content-Length': '1'})
        responses.append(response)
        return response

    monkeypatch.setattr(pool, '_open_https', open_https)
    monkeypatch.setattr(candidate, 'download', lambda *a, **k: pytest.fail('download during discovery'))
    pool.plan_sri_closure(candidate, {url: integrity(body)}, 'npm', 'owner')
    try:
        plan = pool.seal_sri_discovery(candidate)
        row, = plan.values()
        assert row['size'] == len(body)
        assert row['integrity'] == integrity(body)
        assert row['sources'] == {url: {'npm': ['owner']}}
        assert [request.get_method() for request in requests] == ['GET']
        assert all(response.closed for response in responses)
        assert not candidate.links and not list(candidate.objects.iterdir())
    finally:
        candidate._pip_cache_context.cleanup()


@pytest.mark.parametrize('status, headers', [
    (200, {'Content-Length': '42'}),
    (206, {'Content-Length': '1'}),
    (206, {'Content-Range': 'bytes 0-0/*'}),
    (206, {'Content-Range': 'bytes 0-1/42'}),
    (206, {'Content-Range': 'bytes 1-1/42'}),
    (206, {'Content-Range': 'bytes 0-0/0'}),
    (206, {'Content-Range': 'bytes 0-0/42', 'Content-Length': '42'}),
    (206, {'Content-Range': 'bytes 0-0/42', 'Content-Encoding': 'gzip'}),
])
def test_registry_size_rejects_unproven_ranges(monkeypatch, status, headers):
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    response = Response(url, status, headers)
    calls = []

    def open_https(request, **kwargs):
        calls.append(request.get_method())
        return response

    monkeypatch.setattr(pool, '_open_https', open_https)
    with pytest.raises(RuntimeError, match='registry archive'):
        pool._registry_archive_content_length(url)
    assert calls == ['GET'] and response.closed


def test_registry_size_accepts_range_without_content_length(monkeypatch):
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    response = Response(url, 206, {'Content-Range': 'bytes 0-0/42'})
    monkeypatch.setattr(pool, '_open_https', lambda *a, **k: response)
    assert pool._registry_archive_content_length(url) == 42
    assert response.closed


def test_sri_discovery_reuses_verified_archive_without_network(tmp_path, monkeypatch):
    body = b'cached registry archive'
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    sha = hashlib.sha256(body).hexdigest()
    stage = tmp_path / 'stage'
    (stage / 'metadata').mkdir(parents=True)
    candidate = pool.Pool(stage)
    path = candidate.objects / sha[:2] / sha
    path.parent.mkdir()
    path.write_bytes(body)
    for token in pool.sri_parts(integrity(body)):
        candidate.by_sri[token] = sha
    monkeypatch.setattr(pool, '_open_https', lambda *a, **k: pytest.fail('network for verified archive'))
    try:
        pool.plan_sri_closure(candidate, {url: integrity(body)}, 'npm', 'owner')
        assert pool.seal_sri_discovery(candidate) == {}
        assert candidate.by_url[url] == sha
        assert candidate.provenance['npm']['owner'] == [sha]
    finally:
        candidate._pip_cache_context.cleanup()


def test_registry_size_rejects_cross_origin_response(monkeypatch):
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    response = Response('https://example.invalid/fixture.tgz', 206,
                        {'Content-Range': 'bytes 0-0/42'})
    monkeypatch.setattr(pool, '_open_https', lambda *a, **k: response)
    with pytest.raises(RuntimeError, match='untrusted HTTPS endpoint'):
        pool._registry_archive_content_length(url)
    assert response.closed


def test_sri_archive_plan_measures_only_missing_archive(tmp_path, monkeypatch):
    body = b'fixture registry archive'
    url = 'https://registry.npmjs.org/fixture/-/fixture.tgz'
    candidate = pool.Pool(tmp_path)
    calls = []

    def open_https(request, **kwargs):
        calls.append(request.get_method())
        assert request.get_header('Range') == 'bytes=0-0'
        return Response(url, 206, {'Content-Range': f'bytes 0-0/{len(body)}'})

    monkeypatch.setattr(pool, '_open_https', open_https)
    try:
        volume, aliases = pool._sri_archive_plan(candidate, [(url, integrity(body))], 'NPM archives', 'npm', None)
        identity, = volume
        assert volume[identity] == {'size': len(body), 'cached': False, 'retained_bytes': 0}
        assert aliases == {hashlib.sha256(url.encode()).hexdigest(): identity}
        assert calls == ['GET']
    finally:
        candidate._pip_cache_context.cleanup()


def test_sha_archive_measurement_keeps_head(monkeypatch):
    url = 'https://example.invalid/archive.conda'
    response = Response(url, 200, {'Content-Length': '42'})
    def open_https(request, **kwargs):
        assert request.get_method() == 'HEAD'
        return response
    monkeypatch.setattr(pool, '_open_https', open_https)
    assert pool._archive_content_length(url) == 42
    assert response.closed

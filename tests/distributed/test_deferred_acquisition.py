"""Exercise locked archive identities and phase boundaries without live registries."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tomllib

import httpx
import pytest
import superbench_pool as pool
from gpt_trace_transport.local_templates import acquire_locked_objects, pool_acquisition, atomic_json
from workstation_broker import preparation as broker

ROOT = Path(__file__).resolve().parents[2]


def inventory():
    return {'objects': {}, 'files': [], 'url_index': {}, 'provenance': {}}


def sri(body):
    return 'sha512-' + base64.b64encode(hashlib.sha512(body).digest()).decode('ascii')


def test_sri_discovery_and_resumable_acquisition(tmp_path, monkeypatch):
    body = b'authenticated npm archive'
    urls = ['https://registry.npmjs.org/demo/-/demo-1.tgz',
            'https://registry.npmjs.org/demo/-/demo-alias.tgz']
    stage = tmp_path / 'exploration'
    (stage / 'metadata').mkdir(parents=True)
    candidate = pool.Pool(stage)
    candidate.download = lambda *args, **kwargs: pytest.fail('archive body acquired during discovery')
    measured = []
    def length(url):
        measured.append(url)
        return len(body)
    monkeypatch.setattr(pool, '_registry_archive_content_length', length)
    pool.plan_sri_closure(candidate, {url: sri(body) for url in urls}, 'npm', 'owner')
    plan = pool.seal_sri_discovery(candidate)
    identity, = plan
    assert measured == [min(urls)] and not candidate.links
    assert set(plan[identity]['sources']) == set(urls)
    transfer_root = tmp_path / 'transfer'
    transfer_root.mkdir()
    def interrupted(url, path, *, sri, limit):
        assert url == min(urls) and limit == len(body)
        path.write_bytes(body[:3])
        raise OSError('interrupted')
    with pytest.raises(OSError, match='interrupted'):
        pool.acquire_sri_archives(plan, transfer_root, (), transfer=interrupted)
    def resumed(url, path, *, sri, limit):
        assert path.read_bytes() == body[:3]
        with path.open('ab') as stream:
            stream.write(body[3:])
    pool.acquire_sri_archives(plan, transfer_root, (), transfer=resumed)
    pool.acquire_sri_archives(plan, transfer_root, (), transfer=candidate.download)
    received = transfer_root / 'sri' / identity
    sha = hashlib.sha256(body).hexdigest()
    checksums = [(algorithm, value.hex()) for algorithm, value in pool.verify_sri(received, sri(body))]
    result = pool.project_sri_inventory(inventory(), plan, {identity: {
        'sha256': sha, 'size': len(body), 'checksums': checksums}})
    assert list(result['objects']) == [sha]
    assert result['url_index'] == dict.fromkeys(urls, sha)
    assert result['provenance'] == {'npm': {'owner': [sha]}}
    assert result['integrity_checksums'] == [[sha, 'sha512', hashlib.sha512(body).hexdigest()]]
    received.write_bytes(b'X' * len(body))
    with pytest.raises(RuntimeError, match='integrity mismatch'):
        pool.acquire_sri_archives(plan, transfer_root, (), transfer=candidate.download)


def test_signed_apt_discovery_only_reads_index_and_locks_exact_alias(tmp_path, monkeypatch):
    body = b'authenticated apt archive'
    sha = hashlib.sha256(body).hexdigest()
    name, version, arch = 'fixture', '1.0', 'amd64'
    url = 'https://example.invalid/pool/fixture.deb'
    filename = 'fixture_1.0_amd64.deb'
    apt = tmp_path / 'apt'
    apt.mkdir()
    (apt / 'status').write_text('')
    calls = []
    monkeypatch.setattr(pool, '_apt_simulate', lambda opts, packages: {name: version})
    def command(argv, **kwargs):
        calls.append(argv[0])
        if argv[0] == 'apt-get':
            assert '--print-uris' in argv and '--download-only' in argv
            return f"'{url}' {filename} {len(body)} SHA256:{sha}\n"
        assert argv[0] == 'apt-cache' and argv[-1] == name + '=' + version
        return f'Package: {name}\nVersion: {version}\nArchitecture: {arch}\nSize: {len(body)}\nSHA256: {sha}\n'
    monkeypatch.setattr(pool.subprocess, 'check_output', command)
    stage = tmp_path / 'discovery'
    (stage / 'metadata').mkdir(parents=True)
    candidate = pool.Pool(stage)
    candidate.download = lambda *args, **kwargs: pytest.fail('APT archive acquired during metadata discovery')
    resolved = pool._discover_apt_transaction(candidate, apt, [], {name}, arch, {})
    assert calls == ['apt-get', 'apt-cache'] and not candidate.links
    plan = json.loads((stage / 'metadata/apt-acquisition.json').read_bytes())
    closure = {'resolved': resolved}
    projected = pool.project_apt_inventory(inventory(), plan, closure)
    locked = pool_acquisition(projected, set())
    assert locked['transfers'] == {sha: {'url': url, 'size': len(body)}}
    assert locked['aliases'] == [{'path': 'apt/archives/' + filename, 'sha256': sha}]
    transfer = tmp_path / 'transfer'
    transfer.mkdir()
    def fetch(uri, path, *, sha, limit):
        assert (uri, limit) == (url, len(body))
        path.write_bytes(body)
    acquire_locked_objects(locked, transfer, fetch)
    assert (transfer / locked['objects'][sha]['path']).read_bytes() == body
    with pytest.raises(RuntimeError, match='differs from resolved closure'):
        pool.project_apt_inventory(inventory(), plan, {'resolved': []})


def test_system_plan_is_projected_before_transfer(tmp_path):
    policy = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['bootstrap']
    value = {'sha256': policy['miniconda_sha256'],
             'url': 'https://repo.anaconda.com/miniconda/' + policy['miniconda_archive'], 'size': 25}
    inv = inventory()
    (tmp_path / 'metadata').mkdir()
    for name, row in [('conda-acquisition', {}), ('apt-acquisition', {}),
                      ('apt-closure', {'resolved': []}), ('bootstrap-acquisition', value)]:
        path = tmp_path / 'metadata' / (name + '.json')
        atomic_json(path, row)
        raw = path.read_bytes()
        inv['files'].append({'path': path.relative_to(tmp_path).as_posix(), 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)})
    projected = broker._project_system_discovery(pool, tmp_path, inv)
    sha = value['sha256']
    assert projected['provenance']['bootstrap'] == {'miniconda-installer': [sha]}
    plan = pool_acquisition(projected, {row['path'] for row in inv['files']})
    assert plan['transfers'] == {sha: {'url': value['url'], 'size': value['size']}}


def test_cached_source_build_cost_is_secondary_to_network():
    target = pool._target_environment_module().capture_current()
    groups = {'root': {'target': target.as_dict()}}
    candidates = {'root': [{'status': 'planned', 'build_groups': [], 'packages': [{'sha256': 'source', 'kind': 'sdist'}]},
                           {'status': 'planned', 'build_groups': [], 'packages': [{'sha256': 'wheel', 'kind': 'wheel'}]}]}
    sizes = {'source': {'size': 1}, 'wheel': {'size': 10}}
    def choose(cached):
        return pool._global_pip_choose(candidates, ['root'], sizes, cached, seed={'root': 0}, groups=groups)['root']
    assert choose({'source'}) == candidates['root'][0]
    assert choose({'source', 'wheel'}) == candidates['root'][1]


def test_hub_discovery_and_locked_acquisition_do_not_repeat_head(tmp_path):
    path = ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/_hub_artifacts.py'
    spec = importlib.util.spec_from_file_location('hub_phase_fixture', path)
    hub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hub)
    body = b'fixture attachment'
    token = hashlib.sha256(body).hexdigest()
    url = 'https://huggingface.co/datasets/fixture/resolve/' + token[:40] + '/file'
    revision = token[:40]
    methods = []
    def remote(request):
        methods.append(request.method)
        if request.method == 'HEAD':
            return httpx.Response(200, headers={'X-Repo-Commit': revision, 'ETag': token,
                                                 'Content-Length': str(len(body))})
        return httpx.Response(200, stream=httpx.ByteStream(body))
    with httpx.Client(transport=httpx.MockTransport(remote)) as client:
        params = dict(url=url, revision=revision, client=client, authorization=lambda: 'Bearer fixture')
        locked = hub.discover_artifact(tmp_path, **params)
        assert methods == ['HEAD']
        destination = tmp_path / 'sources' / 'file'
        hub.fetch_artifact(tmp_path, destination, **params, locked=locked)
        hub.fetch_artifact(tmp_path, destination, **params, locked=locked)
        assert methods == ['HEAD', 'GET'] and destination.read_bytes() == body
        with pytest.raises(ValueError, match='differs from locked plan'):
            hub.fetch_artifact(tmp_path, destination, **params, locked={**locked, 'size': len(body) + 1})


def test_metadata_apt_requires_signed_plan_and_installs_it_once(tmp_path, monkeypatch):
    import concurrent.futures
    from types import SimpleNamespace

    stage = tmp_path / 'stage'
    candidate = pool.Pool(stage)
    root = tmp_path / 'native'
    root.mkdir()
    runtime = {'root': root, 'apt_install_lock': pool._OwnedLock()}
    body = b'signed fixture package bytes'
    sha = hashlib.sha256(body).hexdigest()
    row = {'package': 'fixture', 'version': '1', 'architecture': 'amd64', 'sha256': sha}
    url = 'https://example.invalid/pool/fixture.deb'
    filename = 'fixture_1_amd64.deb'
    transfers, installs = [], []

    def download(uri, category, key, *, sha):
        assert (uri, category, key, sha) == (url, 'apt', 'signed-apt-closure', row['sha256'])
        transfers.append(sha)
        target = candidate.objects / sha[:2] / sha
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(body)
        return candidate.reference(sha, category, key, len(body))

    def install(argv, observed_runtime, *, install_apt):
        assert install_apt and observed_runtime is runtime
        folder, = argv
        assert (folder / filename).samefile(candidate.objects / sha[:2] / sha)
        assert json.loads((folder / 'acquired.json').read_bytes()) == {
            'requested': ['fixture'], 'artifacts': {filename: {**row, 'size': len(body)}},
            'native_headers': {}}
        installs.append(folder)

    monkeypatch.setattr(candidate, 'download', download)
    candidate.native_guest = SimpleNamespace(run=install)
    try:
        with pytest.raises(RuntimeError, match='requires a signed OS discovery plan'):
            pool._ensure_metadata_apt(candidate, runtime)
        assert not transfers and not installs and not list(root.iterdir())
        candidate._metadata_apt_closure = {'requested': ['fixture'], 'resolved': [row]}
        candidate._planned_apt = {sha: {**row, 'url': url, 'filename': filename, 'size': len(body)}}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            list(executor.map(lambda _: pool._ensure_metadata_apt(candidate, runtime), range(2)))
        assert transfers == [sha]
        assert installs == [root / 'apt-input']
        assert runtime['apt_installed'] is True
    finally:
        candidate._pip_cache_context.cleanup()


def _checksum_inventory(stage, retained, retired):
    value = inventory()
    for payload, category in ((retained, 'npm'), (retired, 'python-exploration')):
        sha = hashlib.sha256(payload).hexdigest()
        relative = f'objects/sha256/{sha[:2]}/{sha}'
        path = stage / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        path.chmod(0o444)
        entry = {'path': relative, 'sha256': sha, 'size': len(payload)}
        value['objects'][sha] = entry
        value['files'].append(entry)
        value['url_index']['https://example.invalid/' + sha] = sha
        value['provenance'][category] = {'owner': [sha]}
        value.setdefault('integrity_checksums', []).append([sha, 'sha512', hashlib.sha512(payload).hexdigest()])
    return value


def test_pip_projection_retires_checksums_with_unselected_objects(tmp_path):
    discovered = _checksum_inventory(tmp_path, b'retained', b'exploration only')
    kept, retired = discovered['objects']
    catalog = {'groups': {}, 'candidates': {}, 'artifacts': {}}
    projected, generated = pool.project_pip_inventory(discovered, catalog, {}, {}, set())
    assert not generated
    assert set(projected['objects']) == {kept}
    assert projected['integrity_checksums'] == [discovered['integrity_checksums'][0]]
    assert len(discovered['integrity_checksums']) == 2
    assert (tmp_path / discovered['objects'][retired]['path']).is_file()
    final = pool.project_sri_inventory(projected, {}, {})
    assert final['integrity_checksums'] == projected['integrity_checksums']
    inconsistent = {**projected, 'integrity_checksums': discovered['integrity_checksums']}
    with pytest.raises(RuntimeError, match='checksum proof has no sealed object'):
        pool.project_pip_inventory(inconsistent, catalog, {}, {}, set())


def test_predecessor_retains_only_sealed_objects_and_verified_checksums(tmp_path):
    from gpt_trace_transport.object_store import ObjectStore
    storage, stage = tmp_path / 'storage', tmp_path / 'stage'
    storage.mkdir()
    old = _checksum_inventory(stage, b'retained', b'exploration only')
    kept, retired = old['objects']
    removed = old['objects'].pop(retired)
    old['files'].remove(removed)
    (stage / removed['path']).unlink()
    old['url_index'] = {url: sha for url, sha in old['url_index'].items() if sha != retired}
    old['provenance'].pop('python-exploration')
    before = json.dumps(old, sort_keys=True)
    with pytest.raises(RuntimeError, match='checksum proof has no sealed object'):
        broker._retain_authenticated_objects(storage, stage, old)
    with pytest.raises(RuntimeError, match='checksum proof has no sealed object'):
        broker._verify_acquired_inventory(stage, old)
    broker._retain_predecessor_objects(storage, stage, old)
    store = ObjectStore(storage)
    assert store.find(kept).samefile(stage / old['objects'][kept]['path'])
    assert store.find_checksum('sha512', old['integrity_checksums'][0][2]).samefile(store.find(kept))
    assert store.find(retired) is None
    assert store.find_checksum('sha512', old['integrity_checksums'][1][2]) is None
    assert json.dumps(old, sort_keys=True) == before
    old['integrity_checksums'][0][2] = hashlib.sha512(b'wrong').hexdigest()
    with pytest.raises(ValueError, match='object differs from its authenticated identity'):
        broker._retain_predecessor_objects(storage, stage, old)

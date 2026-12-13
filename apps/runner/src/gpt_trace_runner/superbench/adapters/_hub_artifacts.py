"""Authenticated immutable Hub sources stored by content on the control host."""

from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.parse import urljoin, urlsplit

from gpt_trace_transport.local_templates import atomic_json, safe, sync_directory
from gpt_trace_transport.object_store import ObjectStore


def _identity(client, url, revision, headers):
    origin = urlsplit(url)
    if origin.scheme != 'https' or not origin.hostname or origin.username or origin.password or origin.fragment:
        raise ValueError('Hub source must be a pinned HTTPS URL')
    visited = set()
    for _ in range(client.max_redirects + 1):
        if url in visited:
            raise ValueError('Hub metadata redirect cycle')
        visited.add(url)
        response = client.head(url, headers=headers, follow_redirects=False)
        commit = response.headers.get('X-Repo-Commit')
        location = response.headers.get('Location', '')
        if response.is_redirect and (commit is None or not urlsplit(location).netloc):
            target = urljoin(url, location)
            if urlsplit(target).scheme != 'https' or urlsplit(target).netloc != origin.netloc:
                raise ValueError('Hub source redirected before supplying its commit identity')
            url = target
            continue
        if not response.is_redirect:
            response.raise_for_status()
        if commit != revision:
            raise ValueError('Hub source does not identify the pinned commit')
        if response.is_redirect:
            token = response.headers.get('X-Linked-Etag', '')
            size = response.headers.get('X-Linked-Size', '')
        else:
            token = response.headers.get('ETag', '')
            size = response.headers.get('Content-Length', '')
        token = token.strip('"')
        if not re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', token) or not size.isdecimal():
            raise ValueError('Hub source lacks a strong blob identity and byte length')
        return token, int(size)
    raise ValueError('Hub metadata redirects exceed the client limit')


def _source_sha(path, token, size):
    safe(path, owner=os.geteuid())
    if path.stat().st_size != size:
        raise ValueError('Hub artifact length differs from its authenticated metadata')
    sha256 = hashlib.sha256()
    git_blob = None
    if len(token) == 40:
        git_blob = hashlib.sha1(f'blob {size}\0'.encode(), usedforsecurity=False)
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha256.update(block)
            if git_blob is not None:
                git_blob.update(block)
    actual = sha256.hexdigest()
    proven = git_blob.hexdigest() if git_blob is not None else actual
    if proven != token:
        raise ValueError('Hub artifact bytes differ from their authenticated identity')
    return actual


def _receive(client, url, headers, partial, size):
    present = partial.exists() or partial.is_symlink()
    offset = 0
    if present:
        safe(partial, owner=os.geteuid())
        info = partial.stat()
        if info.st_size > size or (info.st_size < size and info.st_nlink != 1):
            raise ValueError('Hub partial has an invalid size or ownership')
        offset = info.st_size
        if offset == size:
            return
    if offset:
        headers = {**headers, 'Range': f'bytes={offset}-'}
    with client.stream('GET', url, headers=headers, follow_redirects=True) as response:
        response.raise_for_status()
        if response.url.scheme != 'https' or response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
            raise ValueError('Hub download response transport differs from the request')
        if offset:
            if response.status_code != 206 or response.headers.get('Content-Range') != f'bytes {offset}-{size - 1}/{size}':
                raise ValueError('Hub server did not continue the retained byte range')
        elif response.status_code != 200:
            raise ValueError('Hub server did not return the full blob')
        with partial.open('ab' if present else 'xb') as stream:
            for block in response.iter_raw():
                offset += len(block)
                if offset > size:
                    raise ValueError('Hub response exceeds the authenticated length')
                stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
    if offset != size:
        raise ValueError('Hub response ended before the authenticated length')


def _stored_blob(store, client, url, headers, token, size, partial):
    if len(token) == 64:
        with store.acquisition(token):
            source = store.find(token, size=size)
            if source is not None:
                return source
            _receive(client, url, headers, partial, size)
            return store.publish(partial, token, size=size, seal_owned=True)
    _receive(client, url, headers, partial, size)
    sha = _source_sha(partial, token, size)
    return store.publish(partial, sha, size=size, seal_owned=True)


def discover_artifact(storage, *, url, revision, client, authorization):
    """Authenticate the remote identity and length without transferring the body."""
    origin = hashlib.sha256(url.encode()).hexdigest()
    receipt = storage / 'hub-receipts' / (origin + '.json')
    if receipt.exists() or receipt.is_symlink():
        record = json.loads(safe(receipt, immutable=True, owner=os.geteuid()).read_bytes())
        if record['url'] != url or record['revision'] != revision:
            raise ValueError('stored Hub receipt belongs to a different source')
        token, size = record['etag'], record['size']
    else:
        token, size = _identity(client, url, revision,
                                {'Authorization': authorization(), 'Accept-Encoding': 'identity'})
    locked = {'url': url, 'revision': revision, 'etag': token, 'size': size}
    validate_artifact_identity(locked, url=url, revision=revision)
    return locked


def validate_artifact_identity(locked, *, url, revision):
    if (set(locked) != {'url', 'revision', 'etag', 'size'} or locked['url'] != url
            or locked['revision'] != revision
            or not re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', str(locked['etag']))
            or type(locked['size']) is not int or locked['size'] < 0):
        raise ValueError('invalid locked Hub source identity')


def fetch_artifact(storage, destination, *, url, revision, client, authorization, locked=None):
    """Use a durable source receipt or authenticate the pinned remote blob."""
    if locked is not None:
        validate_artifact_identity(locked, url=url, revision=revision)
    destination.parent.mkdir(parents=True, exist_ok=True)
    safe(destination.parent, directory=True, owner=os.geteuid())
    store = ObjectStore(storage)
    origin = hashlib.sha256(url.encode()).hexdigest()
    receipts = storage / 'hub-receipts'
    receipts.mkdir(mode=0o700, exist_ok=True)
    safe(receipts, directory=True, owner=os.geteuid())
    receipt = receipts / (origin + '.json')
    partial = destination.with_suffix(destination.suffix + '.part')
    with store.acquisition(origin, scope='hub-receipt'):
        if receipt.exists() or receipt.is_symlink():
            record = json.loads(safe(receipt, immutable=True, owner=os.geteuid()).read_bytes())
            if record['url'] != url or record['revision'] != revision:
                raise ValueError('stored Hub receipt belongs to a different source')
            if locked is not None and any(record[key] != value for key, value in locked.items()):
                raise ValueError('stored Hub receipt differs from locked plan')
            if destination.exists() or destination.is_symlink():
                store.publish(destination, record['sha256'], size=record['size'], seal_owned=True)
            else:
                cached = store.find(record['sha256'], size=record['size'])
                if cached is None:
                    raise ValueError('Hub receipt references bytes missing from the store')
                os.link(cached, destination)
                sync_directory(destination.parent)
            return destination

        headers = {'Authorization': authorization(), 'Accept-Encoding': 'identity'}
        token, size = (_identity(client, url, revision, headers) if locked is None
                       else (locked['etag'], locked['size']))
        if destination.exists() or destination.is_symlink():
            sha = _source_sha(destination, token, size)
            store.publish(destination, sha, size=size, seal_owned=True)
        else:
            source = _stored_blob(store, client, url, headers, token, size, partial)
            os.link(source, destination)
            sync_directory(destination.parent)
            sha = source.name
        atomic_json(receipt, {'url': url, 'revision': revision, 'size': size, 'sha256': sha, 'etag': token})
        if partial.is_file() and not partial.is_symlink() and partial.samefile(destination):
            partial.unlink()
            sync_directory(destination.parent)
        return destination

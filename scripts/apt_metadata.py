"""Persistent, signed APT metadata. Transaction lists are derived views."""
from __future__ import annotations

import datetime
import email.utils
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.parse
from pathlib import Path


_SHA = re.compile(r'[a-f0-9]{64}\Z')
_COMPRESSIONS = ('', '.gz', '.xz', '.bz2', '.lz4', '.zst')


def _regular(path):
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('unsafe APT metadata path: ' + str(path))
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError('non-file APT metadata: ' + str(path))
    return True


def _directory(path):
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('unsafe APT knowledge directory: ' + str(path))
    if not path.exists():
        _directory(path.parent)
        try:
            path.mkdir()
        except FileExistsError:
            pass
        _sync(path.parent)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError('invalid APT knowledge directory')
    return path


def _sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _identity(*values):
    import json
    return hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()


def _matches(path, record):
    return (_regular(path) and path.stat().st_size == record['size']
            and _digest(path) == record['sha256'])


def _publish(source, target, record):
    """Publish verified bytes without replacing an earlier object."""
    if not _matches(source, record):
        raise RuntimeError('APT knowledge input differs from its identity: ' + str(source))
    _directory(target.parent)
    if _regular(target):
        if not _matches(target, record):
            raise RuntimeError('corrupt persistent APT metadata: ' + str(target))
        return target
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.incoming-', delete=False) as output:
        temporary = Path(output.name)
        try:
            with source.open('rb') as stream:
                shutil.copyfileobj(stream, output)
            output.flush()
            os.fsync(output.fileno())
            if not _matches(temporary, record):
                raise RuntimeError('APT metadata changed during publication')
            os.fchmod(output.fileno(), 0o444)
            try:
                os.link(temporary, target)
            except FileExistsError:
                if not _matches(target, record):
                    raise RuntimeError('conflicting persistent APT metadata')
            _sync(target.parent)
        finally:
            temporary.unlink()
    return target


def _record(path):
    if not _regular(path):
        raise RuntimeError('missing APT metadata: ' + str(path))
    return {'size': path.stat().st_size, 'sha256': _digest(path)}


def release_index(text, suite, components, architecture, *, now=None):
    fields, hashes = {}, {}
    section = None
    for line in text.splitlines():
        if not line:
            continue
        if not line[0].isspace():
            key, sep, value = line.partition(':')
            if not sep or key in fields:
                raise RuntimeError('invalid signed APT Release field')
            fields[key] = value.strip()
            section = key
        elif section == 'SHA256':
            parts = line.split()
            if len(parts) != 3 or not _SHA.fullmatch(parts[0]) or not parts[1].isdigit():
                raise RuntimeError('invalid signed APT Release checksum')
            sha, size, name = parts
            if (name in hashes or Path(name).is_absolute() or '..' in Path(name).parts
                    or Path(name).as_posix() != name or '\\' in name):
                raise RuntimeError('invalid signed APT index path')
            hashes[name] = {'sha256': sha, 'size': int(size)}
    if (suite not in (fields.get('Suite'), fields.get('Codename'))
            or architecture not in fields.get('Architectures', '').split()
            or not set(components) <= {c.rsplit('/', 1)[-1] for c in fields.get('Components', '').split()}):
        raise RuntimeError('signed APT Release differs from requested source')
    try:
        date = email.utils.parsedate_to_datetime(fields['Date'])
        expiry = email.utils.parsedate_to_datetime(fields['Valid-Until']) if 'Valid-Until' in fields else None
        now = datetime.datetime.now(datetime.timezone.utc) if now is None else now
        if date.tzinfo is None or expiry is not None and (expiry.tzinfo is None or expiry < date):
            raise ValueError('invalid Release time')
    except (KeyError, ValueError, TypeError) as exc:
        raise RuntimeError('invalid signed APT Release dates') from exc
    if date > now:
        raise RuntimeError('signed APT Release is not valid yet')
    targets = []
    for component in components:
        architectures = [architecture]
        if ('all' in fields.get('Architectures', '').split() and architecture != 'all'
                and 'Packages' not in fields.get('No-Support-for-Architecture-all', '').split()):
            architectures.append('all')
        for arch in architectures:
            name = component + '/binary-' + arch + '/Packages'
            if name not in hashes:
                if arch == 'all' and not any(name + ext in hashes for ext in _COMPRESSIONS):
                    continue
                raise RuntimeError('signed APT Packages identity missing: ' + name)
            variants = {ext: hashes[name + ext] for ext in _COMPRESSIONS if name + ext in hashes}
            targets.append((name, variants))
    return date, expiry is not None and now >= expiry, fields, targets


class AptMetadata:
    def __init__(self, root, *, objects, retained, timeout, cadence, release_limit, authenticate, fetch, operation, terminate, materialize):
        self.root = _directory(Path(root))
        self.objects = _directory(Path(objects))
        self.release_limit = release_limit
        self.retained = tuple(Path(p) for p in retained)
        self.timeout, self.cadence = timeout, cadence
        self.authenticate, self.fetch = authenticate, fetch
        self.operation, self.terminate = operation, terminate
        self.materialize = materialize

    def _object(self, sha):
        if not _SHA.fullmatch(sha):
            raise RuntimeError('invalid APT metadata SHA-256')
        return self.objects / sha[:2] / sha

    def _store(self, path, record):
        return _publish(path, self._object(record['sha256']), record)

    def _get(self, record):
        path = self._object(record['sha256'])
        if not _regular(path):
            return None
        if not _matches(path, record):
            raise RuntimeError('corrupt persistent APT metadata: ' + record['sha256'])
        return path

    def _view(self, source, destination, record):
        if not _matches(source, record):
            raise RuntimeError('signed APT view source differs')
        self.materialize(record['sha256'], destination)
        if not _matches(destination, record):
            raise RuntimeError('signed APT view differs from authenticated bytes')
        return destination

    def _hints(self, kind, key):
        directory = _directory(self.root / kind / key)
        for path in sorted(directory.iterdir()):
            if path.name.startswith('.incoming-'):
                continue
            if not _SHA.fullmatch(path.name) or not _regular(path) or path.stat().st_size:
                raise RuntimeError('invalid APT metadata reference: ' + str(path))
            target = self._object(path.name)
            if not _regular(target) or _digest(target) != path.name:
                raise RuntimeError('APT metadata reference has no verified object: ' + path.name)
            yield target

    def _remember(self, kind, key, source):
        record = _record(source)
        target = self._store(source, record)
        directory = _directory(self.root / kind / key)
        marker = directory / record['sha256']
        if not _regular(marker):
            with tempfile.NamedTemporaryFile(dir=directory, prefix='.incoming-', delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    os.fchmod(stream.fileno(), 0o444)
                    os.fsync(stream.fileno())
                    os.link(temporary, marker)
                    _sync(directory)
                finally:
                    temporary.unlink()
        elif marker.stat().st_size:
            raise RuntimeError('invalid APT metadata reference')
        return target

    def keyring(self, destination, *, url, fingerprint, validate, acquire):
        key = _identity(url, fingerprint)
        local = list(self._hints('keys', key))
        if not local:
            local = [stage / 'apt' / destination.name for stage in self.retained
                     if _regular(stage / 'apt' / destination.name)]
        if local:
            # The pinned fingerprint, not the former preparation, authorizes reuse.
            for path in local:
                validate(path)
            path = self._remember('keys', key, local[0])
            _publish(path, destination, _record(path))
        else:
            acquire(destination)
            validate(destination)
            self._remember('keys', key, destination)

    def _release(self, uri, suite, components, architecture, ring, fingerprint, prefix, destination):
        key = _identity(uri, suite, fingerprint)
        candidates = list(self._hints('releases', key))
        if not candidates:
            for stage in self.retained:
                for directory in (stage / 'apt/lists', stage / 'apt/lists/partial'):
                    path = directory / (prefix + 'InRelease')
                    if not _regular(path):
                        continue
                    # An interrupted clear-signed envelope cannot authenticate anything.
                    if directory.name == 'partial' and not path.read_bytes().rstrip().endswith(b'-----END PGP SIGNATURE-----'):
                        continue
                    candidates.append(path)
        admitted = []
        for path in candidates:
            text = self.authenticate(ring, path, fingerprint)
            date, expired, fields, targets = release_index(text, suite, components, architecture)
            admitted.append((date, hashlib.sha256(text.encode()).hexdigest(), path, fields, targets, expired))
        newest = None
        if admitted:
            date = max(row[0] for row in admitted)
            choices = [row for row in admitted if row[0] == date]
            if len({row[1] for row in choices}) != 1:
                raise RuntimeError('conflicting signed APT Releases with the same date')
            newest = min(choices, key=lambda row: str(row[2]))
        if newest is not None and not newest[-1]:
            _, _, path, fields, targets, _ = newest
        else:
            # Only a genuinely absent/expired signed snapshot requires network I/O.
            path = destination.parent / ('.' + destination.name + '.incoming')
            self.fetch(uri + '/dists/' + suite + '/InRelease', path, limit=self.release_limit)
            text = self.authenticate(ring, path, fingerprint)
            _, expired, fields, targets = release_index(text, suite, components, architecture)
            if expired:
                raise RuntimeError('downloaded signed APT Release is expired')
        cached = self._remember('releases', key, path)
        self._view(cached, destination, _record(cached))
        if path.parent == destination.parent and path.name.startswith('.'):
            path.unlink()
        return fields, targets, _record(cached)

    def _apt_helper(self):
        if not hasattr(self, '_helper'):
            with self.operation('locate installed APT decoder'):
                paths = subprocess.check_output(['dpkg-query', '-L', 'apt'], text=True, timeout=self.timeout)
            helpers = [Path(line) for line in paths.splitlines() if Path(line).name == 'apt-helper'
                       and Path(line).is_absolute() and Path(line).is_file() and os.access(line, os.X_OK)]
            if len(helpers) != 1:
                raise RuntimeError('installed APT decoder has no unique executable identity')
            self._helper = str(helpers[0])
        return self._helper

    def _decode(self, source, destination, record):
        """Check the signed uncompressed digest, including APT's local LZ4 form."""
        import select
        import time
        deadline = time.monotonic() + self.timeout
        count = 0
        with self.operation('decode signed APT index'):
            with tempfile.TemporaryFile() as errors, destination.open('xb') as output:
                process = subprocess.Popen([self._apt_helper(), 'cat-file', str(source)],
                                           stdout=subprocess.PIPE, stderr=errors, start_new_session=True)
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError('APT index decoding exceeded deadline')
                        ready, _, _ = select.select([process.stdout], [], [], min(self.cadence, remaining))
                        if not ready:
                            continue
                        data = os.read(process.stdout.fileno(), 1048576)
                        if not data:
                            break
                        count += len(data)
                        if count > record['size']:
                            self.terminate(process)
                            return False
                        output.write(data)
                    code = process.wait(timeout=max(0, deadline - time.monotonic()))
                    if code:
                        return False
                    output.flush()
                    os.fsync(output.fileno())
                except BaseException:
                    self.terminate(process)
                    raise
                finally:
                    process.stdout.close()
        return _matches(destination, record)

    def _index(self, uri, suite, fields, name, variants, release, prefix, destination):
        record = variants['']
        cached = self._get(record)
        if cached is not None:
            return self._view(cached, destination, record)
        if record['size'] == 0 and record['sha256'] == hashlib.sha256(b'').hexdigest():
            with tempfile.NamedTemporaryFile(dir=destination.parent) as empty:
                return self._view(self._store(Path(empty.name), record), destination, record)
        # Legacy native APT lists may be recompressed locally, so the signed
        # uncompressed digest (not their filename or compression) is decisive.
        retained = []
        for stage in self.retained:
            lists = stage / 'apt/lists'
            for directory in (lists, lists / 'partial'):
                for ext in _COMPRESSIONS:
                    path = directory / (prefix + name.replace('/', '_') + ext)
                    if _regular(path):
                        retained.append((path, ext, directory.name == 'partial', lists))
        for path, ext, partial, _lists in retained:
            if ext == '' and _matches(path, record):
                return self._view(self._store(path, record), destination, record)
            if not ext or partial and (ext not in variants or not _matches(path, variants[ext])):
                continue
            with tempfile.TemporaryDirectory(dir=destination.parent) as scratch:
                raw = Path(scratch) / 'Packages'
                if self._decode(path, raw, record):
                    return self._view(self._store(raw, record), destination, record)
        choices = []
        for ext, compressed in variants.items():
            stored = self._get(compressed)
            if stored is not None:
                choices.append((0, ext, stored, None, None))
                continue
            # A complete signed compressed representation is reusable as-is.
            sources = [path for path, suffix, _partial, _lists in retained
                       if suffix == ext and _matches(path, compressed)]
            if sources:
                choices.append((0, ext, self._store(sources[0], compressed), None, None))
                continue
            partial_path = self.root / 'partial' / compressed['sha256']
            _directory(partial_path.parent)
            if _regular(partial_path) and partial_path.stat().st_size > compressed['size']:
                raise RuntimeError('retained APT prefix exceeds signed size')
            # An old partial is reusable only under the exact same signed Release.
            candidates = []
            for path, suffix, partial, lists in retained:
                if suffix != ext or not partial or path.stat().st_size >= compressed['size']:
                    continue
                releases = (lists / (prefix + 'InRelease'), lists / 'partial' / (prefix + 'InRelease'))
                if any(_matches(old, release) for old in releases):
                    candidates.append(path)
            current_size = partial_path.stat().st_size if _regular(partial_path) else 0
            prior = max(candidates, key=lambda p: p.stat().st_size, default=None)
            if prior is not None and prior.stat().st_size <= current_size:
                prior = None
            remaining = compressed['size'] - (prior.stat().st_size if prior is not None else current_size)
            choices.append((remaining, ext, None, partial_path, prior))
        _, ext, stored, partial_path, prior = min(choices, key=lambda row: (row[0], row[1]))
        if prior is not None:
            with tempfile.NamedTemporaryFile(dir=partial_path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    with prior.open('rb') as inp:
                        shutil.copyfileobj(inp, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.replace(temporary, partial_path)
                    _sync(partial_path.parent)
                finally:
                    temporary.unlink(missing_ok=True)
        compressed = variants[ext]
        if stored is None:
            relative = name + ext
            if fields.get('Acquire-By-Hash', '').lower() == 'yes':
                relative = str(Path(relative).parent / 'by-hash/SHA256' / compressed['sha256'])
            self.fetch(uri + '/dists/' + suite + '/' + relative, partial_path,
                       sha=compressed['sha256'], limit=compressed['size'])
            stored = self._store(partial_path, compressed)
            partial_path.unlink()
            _sync(partial_path.parent)
        if not ext:
            return self._view(stored, destination, record)
        with tempfile.TemporaryDirectory(dir=destination.parent) as scratch:
            # apt-helper identifies compression by the filename suffix.
            encoded = Path(scratch) / ('Packages' + ext)
            shutil.copyfile(stored, encoded)
            raw = Path(scratch) / 'Packages'
            if not self._decode(encoded, raw, record):
                raise RuntimeError('signed compressed APT index differs from uncompressed identity')
            return self._view(self._store(raw, record), destination, record)

    def prepare(self, lists, *, uri, suite, components, architecture, ring, fingerprint):
        endpoint = urllib.parse.urlsplit(uri)
        prefix = endpoint.netloc + endpoint.path.rstrip('/').replace('/', '_') + '_dists_' + suite + '_'
        lists = _directory(Path(lists))
        fields, targets, release = self._release(uri, suite, components, architecture, ring,
                                                 fingerprint, prefix, lists / (prefix + 'InRelease'))
        for name, variants in targets:
            self._index(uri, suite, fields, name, variants, release, prefix,
                        lists / (prefix + name.replace('/', '_')))

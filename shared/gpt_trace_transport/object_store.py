"""Verified immutable bytes on a shared filesystem."""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .local_templates import SHA, content_digests, safe, sync_directory


class ObjectStore:
    def __init__(self, storage):
        self.storage = Path(storage).absolute()
        self.owner = os.geteuid()

    def _entry(self, algorithm, token, *, create):
        if (algorithm not in ('sha256', 'sha384', 'sha512') or not isinstance(token, str)
                or not re.fullmatch('[a-f0-9]+', token) or len(token) != hashlib.new(algorithm).digest_size * 2):
            raise ValueError('invalid object checksum identity')
        directory = self._directory('objects', algorithm, token[:2], create=create)
        return None if directory is None else directory / token

    def _directory(self, *components, create):
        directory = safe(self.storage, directory=True, owner=self.owner)
        for component in components:
            directory = directory / component
            if create:
                try:
                    directory.mkdir(mode=0o700)
                except FileExistsError:
                    pass
                else:
                    sync_directory(directory.parent)
            try:
                safe(directory, directory=True, owner=self.owner)
            except FileNotFoundError:
                return None
        return directory

    def _object_path(self, sha, *, create):
        return self._entry('sha256', sha, create=create)

    def _verify(self, path, sha, size, *, immutable=True, checksums=()):
        path = safe(path, immutable=immutable, owner=self.owner)
        expected = {'sha256': sha, **dict(checksums)}
        if (size is not None and path.stat().st_size != size) or content_digests(path, expected, immutable=immutable) != expected:
            raise ValueError('object differs from its authenticated identity: ' + sha)
        return path

    def find(self, sha, *, size=None):
        """Return verified bytes for an authenticated identity, if present."""
        path = self._object_path(sha, create=False)
        if path is None:
            return None
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        return self._verify(path, sha, size)

    def find_checksum(self, algorithm, checksum):
        if algorithm == 'sha256':
            return self.find(checksum)
        entry = self._entry(algorithm, checksum, create=False)
        if entry is None:
            return None
        try:
            raw = safe(entry, immutable=True, owner=self.owner).read_text()
        except FileNotFoundError:
            return None
        if SHA.fullmatch(raw) is None:
            raise ValueError('checksum index has an invalid canonical identity: ' + checksum)
        path = self._object_path(raw, create=False)
        if path is None:
            raise ValueError('checksum index has no canonical object: ' + checksum)
        return self._verify(path, raw, None, checksums=((algorithm, checksum),))

    @contextmanager
    def acquisition(self, sha, *, scope='content'):
        """Serialize lookup and transfer for callers sharing this volume."""
        if not isinstance(sha, str) or SHA.fullmatch(sha) is None or not re.fullmatch('[a-z][a-z-]*', scope):
            raise ValueError('invalid object acquisition lock identity')
        directory = self._directory('locks', scope, sha[:2], create=True)
        lock = directory / sha
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ValueError('unsafe object acquisition lock: ' + sha)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    def publish(self, source, sha, *, size=None, seal_owned=False, checksums=()):
        """Publish an immutable verified inode with an atomic no-clobber link."""
        aliases = dict(checksums)
        if len(aliases) != len(checksums) or 'sha256' in aliases:
            raise ValueError('object has conflicting alternate checksums: ' + sha)
        if not aliases.keys() <= {'sha384', 'sha512'}:
            raise ValueError('invalid alternate object checksum algorithm')
        source = self._verify(Path(source), sha, size, immutable=not seal_owned, checksums=checksums)
        if seal_owned and source.stat().st_mode & 0o222:
            if source.stat().st_nlink != 1:
                raise ValueError('mutable object has other references: ' + sha)
            source.chmod(0o444)
        target = self._object_path(sha, create=True)
        if target is None:
            raise RuntimeError('object directory disappeared during publication')
        try:
            with source.open('rb') as handle:
                os.fsync(handle.fileno())
            os.link(source, target, follow_symlinks=False)
        except FileExistsError:
            if target.samefile(source):
                safe(target, immutable=True, owner=self.owner)
            else:
                self._verify(target, sha, size, checksums=checksums)
        sync_directory(target.parent)
        for algorithm, checksum in checksums:
            self._publish_checksum(algorithm, checksum, sha)
        return target

    def retain_completed(self, corpus, *, producer_uid):
        """Adopt completed SHA objects after the broker proves all writers stopped.

        Names in an interrupted acquisition are not receipts. Verify the bytes
        before admitting their inode to the root-owned immutable store. No
        transaction manifest or operation ID is required for content identity.
        """
        corpus = Path(corpus)
        if any(path.is_symlink() for path in (corpus, *corpus.parents)):
            raise ValueError('unsafe retained acquisition corpus')
        if not corpus.exists():
            return set()
        if not corpus.is_dir() or corpus.stat().st_uid not in (self.owner, producer_uid):
            raise ValueError('untrusted retained acquisition corpus')
        rejected = set()
        for shard in sorted(corpus.iterdir()):
            if (not re.fullmatch('[a-f0-9]{2}', shard.name) or shard.is_symlink()
                    or not shard.is_dir() or shard.stat().st_uid not in (self.owner, producer_uid)):
                raise ValueError('unsafe retained acquisition shard: ' + str(shard))
            for source in sorted(shard.iterdir()):
                sha = source.name
                # Atomic writers may leave an uncommitted temporary file on
                # interruption. It has no admitted content identity yet.
                if source.name.startswith('.incoming-'):
                    continue
                if not SHA.fullmatch(sha) or sha[:2] != shard.name or source.is_symlink():
                    raise ValueError('invalid retained content identity: ' + str(source))
                info = source.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid not in (self.owner, producer_uid):
                    raise ValueError('untrusted retained acquisition object: ' + str(source))
                target = self._object_path(sha, create=False)
                if target is not None and (target.exists() or target.is_symlink()):
                    safe(target, immutable=True, owner=self.owner)
                    # Canonical bytes were already admitted. The lookup that
                    # consumes them rechecks their digest; no bulk rehash here.
                    continue
                checksums = content_digests(source, ('sha256', 'sha384', 'sha512'))
                if checksums.pop('sha256') != sha:
                    rejected.add(sha)
                    continue
                descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    opened = os.fstat(descriptor)
                    signature = lambda value: (value.st_dev, value.st_ino, value.st_size,
                                               value.st_mtime_ns, value.st_ctime_ns, value.st_uid, value.st_mode)
                    if signature(opened) != signature(info):
                        raise ValueError('retained acquisition object changed before sealing: ' + sha)
                    if opened.st_uid != self.owner:
                        os.fchown(descriptor, self.owner, os.getegid())
                    os.fchmod(descriptor, 0o444)
                    os.fsync(descriptor)
                    named = source.lstat()
                    if (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
                        raise ValueError('retained acquisition inode changed during sealing: ' + sha)
                finally:
                    os.close(descriptor)
                self.publish(source, sha, size=info.st_size, checksums=tuple(checksums.items()))
        return rejected

    def _publish_checksum(self, algorithm, checksum, sha):
        entry = self._entry(algorithm, checksum, create=True)
        if entry.exists() or entry.is_symlink():
            if safe(entry, immutable=True, owner=self.owner).read_text() != sha:
                raise ValueError('checksum alias points to different bytes: ' + checksum)
            return
        with tempfile.NamedTemporaryFile(dir=entry.parent, mode='w') as stream:
            stream.write(sha)
            stream.flush()
            os.fchmod(stream.fileno(), 0o444)
            os.fsync(stream.fileno())
            try:
                os.link(stream.name, entry, follow_symlinks=False)
            except FileExistsError:
                if safe(entry, immutable=True, owner=self.owner).read_text() != sha:
                    raise ValueError('checksum alias points to different bytes: ' + checksum)
            sync_directory(entry.parent)

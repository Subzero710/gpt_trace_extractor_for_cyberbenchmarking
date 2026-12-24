"""Verified immutable results addressed by the semantic identity of their inputs."""
from pathlib import Path
import os
import re

from .local_templates import SHA, content_digests, safe, sync_directory
from .object_store import ObjectStore


class ResultStore:
    def __init__(self, storage):
        self.objects = ObjectStore(storage)

    def _entry(self, kind, identity, *, create):
        if not isinstance(kind, str) or not re.fullmatch('[a-z][a-z-]*', kind):
            raise ValueError('invalid result kind')
        if not isinstance(identity, str) or not SHA.fullmatch(identity):
            raise ValueError('invalid result identity')
        directory = self.objects._directory('results', kind, identity[:2], create=create)
        return None if directory is None else directory / identity

    def publish(self, kind, identity, source, sha, *, size):
        with self.objects.acquisition(identity, scope='result-' + kind):
            canonical = self.objects.publish(source, sha, size=size)
            entry = self._entry(kind, identity, create=True)
            try:
                os.link(canonical, entry, follow_symlinks=False)
            except FileExistsError:
                if not safe(entry, immutable=True, owner=self.objects.owner).samefile(canonical):
                    raise ValueError('conflicting results for one semantic identity: ' + identity)
            sync_directory(entry.parent)
            return entry

    def find(self, kind, identity):
        entry = self._entry(kind, identity, create=False)
        if entry is None:
            return None
        try:
            safe(entry, immutable=True, owner=self.objects.owner)
        except FileNotFoundError:
            return None
        sha = content_digests(entry, ('sha256',), immutable=True)['sha256']
        canonical = self.objects.find(sha, size=entry.stat().st_size)
        if canonical is None or not canonical.samefile(entry):
            raise ValueError('result has no matching immutable content object: ' + identity)
        return canonical

    def entries(self, kind):
        """Enumerate sealed identities without trusting mutable directory hints."""
        if not isinstance(kind, str) or not re.fullmatch('[a-z][a-z-]*', kind):
            raise ValueError('invalid result kind')
        directory = self.objects._directory('results', kind, create=False)
        if directory is None:
            return
        for shard in sorted(directory.iterdir()):
            if not re.fullmatch('[a-f0-9]{2}', shard.name):
                raise ValueError('invalid result shard identity')
            safe(shard, directory=True, owner=self.objects.owner)
            for path in sorted(shard.iterdir()):
                if not SHA.fullmatch(path.name) or path.name[:2] != shard.name:
                    raise ValueError('invalid stored result identity')
                source = self.find(kind, path.name)
                if source is None:
                    raise ValueError('sealed result disappeared during enumeration')
                yield path.name, source

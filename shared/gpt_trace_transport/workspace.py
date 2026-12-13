"""Durable ownership and retirement of private, exclusively supervised work volumes."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .local_templates import atomic_json, digest, safe, sync_directory


def _inode(path):
    info = safe(path).stat()
    if info.st_nlink != 1 or path.is_mount():
        raise RuntimeError('workspace is not an exclusively owned file: ' + str(path))
    return [info.st_dev, info.st_ino]


def durable_file(path):
    path = safe(path)
    with path.open('rb') as stream:
        os.fsync(stream.fileno())
    sync_directory(path.parent)
    return path


class Workspace:
    """The caller holds the exclusive producer/build lock throughout use.

    A workspace is never a published backing image. Allocation intent precedes
    creation; retirement intent follows durable, independently validated output.
    """
    def __init__(self, storage, image, owner):
        self.storage = safe(storage, directory=True).absolute()
        self.image = Path(image).absolute()
        if not self.image.is_relative_to(self.storage):
            raise ValueError('workspace escapes its storage')
        self.owner = owner
        self.journal = self.image.with_suffix(self.image.suffix + '.lease.json')

    def _read(self):
        if not self.journal.exists() and not self.journal.is_symlink():
            return None
        row = json.loads(safe(self.journal, immutable=True).read_bytes())
        if (row.get('schema') != 1 or row.get('owner') != self.owner
                or row.get('image') != self.image.relative_to(self.storage).as_posix()
                or row.get('phase') not in {'creating', 'active', 'retiring'}):
            raise RuntimeError('workspace ownership differs: ' + str(self.image))
        return row

    def _write(self, row):
        atomic_json(self.journal, row)

    def reconcile(self, *, validate_image):
        row = self._read()
        exists = self.image.exists() or self.image.is_symlink()
        if row is None:
            if exists:
                raise RuntimeError('unregistered workspace volume: ' + str(self.image))
            return None
        if row['phase'] == 'creating':
            if not exists:
                self.journal.unlink()
                sync_directory(self.journal.parent)
                return None
            validate_image(self.image, Path(row['backing']))
            row = {**row, 'phase': 'active', 'inode': _inode(self.image)}
            self._write(row)
        if row['phase'] == 'active':
            if not exists or _inode(self.image) != row['inode']:
                raise RuntimeError('active workspace inode differs: ' + str(self.image))
            return row
        if row['phase'] != 'retiring':
            raise RuntimeError('invalid workspace lifecycle phase')
        proof = row['proof']
        path = self.storage / proof['path']
        if not path.resolve().is_relative_to(self.storage):
            raise RuntimeError('workspace retirement proof escapes storage')
        if digest(safe(path, immutable=True)) != proof['sha256']:
            raise RuntimeError('workspace retirement proof changed')
        if exists:
            if _inode(self.image) != row['inode']:
                raise RuntimeError('retiring workspace inode differs')
            validate_image(self.image, Path(row['backing']))
            self.image.unlink()
            sync_directory(self.image.parent)
        self.journal.unlink()
        sync_directory(self.journal.parent)
        return None

    def active_backing(self, *, validate_image):
        """Resolve an existing lease against its own immutable parent, not a new job's parent."""
        row = self.reconcile(validate_image=validate_image)
        if row is None:
            return None
        backing = Path(row['backing'])
        if (not backing.is_absolute() or '..' in backing.parts
                or not backing.is_relative_to(self.storage)):
            raise RuntimeError('workspace backing escapes its storage: ' + str(backing))
        if not backing.is_file():
            raise RuntimeError('recorded workspace backing is missing; retained: '
                               + str(self.image) + ' -> ' + str(backing))
        backing = safe(backing, immutable=True)
        validate_image(self.image, backing)
        return backing

    def allocate(self, backing, *, create, validate_image):
        self.image.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        safe(self.image.parent, directory=True)
        if self.reconcile(validate_image=validate_image) is not None:
            raise RuntimeError('previous workspace must be reconciled before allocation')
        backing = safe(backing, immutable=True).absolute()
        row = {'schema': 1, 'owner': self.owner, 'phase': 'creating',
               'image': self.image.relative_to(self.storage).as_posix(), 'backing': str(backing)}
        self._write(row)
        create(self.image, backing)
        validate_image(self.image, backing)
        durable_file(self.image)
        self._write({**row, 'phase': 'active', 'inode': _inode(self.image)})
        return self.image

    def adopt_completed(self, backing, *, validate_image):
        """Register a verified private historical leaf for retirement.

        The caller must have proved completion and exclusive ownership under
        the producer lock, exactly as for a newly allocated workspace.
        """
        backing = safe(backing, immutable=True).absolute()
        if self.journal.exists() or self.journal.is_symlink():
            row = self._read()
            recorded = safe(Path(row['backing']), immutable=True)
            if not recorded.samefile(backing):
                raise RuntimeError('completed workspace ownership differs')
            row = self.reconcile(validate_image=validate_image)
            if row is None:
                return False
            validate_image(self.image, recorded)
        validate_image(self.image, backing)
        inode = _inode(self.image)
        if not self.journal.exists():
            self._write({'schema': 1, 'owner': self.owner, 'phase': 'active',
                         'image': self.image.relative_to(self.storage).as_posix(),
                         'backing': str(backing), 'inode': inode})
        return True

    def retire(self, proof, *, validate_image):
        row = self._read()
        if row is None or row['phase'] != 'active' or _inode(self.image) != row['inode']:
            raise RuntimeError('workspace retirement requires its active ownership record')
        validate_image(self.image, Path(row['backing']))
        proof = durable_file(safe(proof, immutable=True)).absolute()
        if not proof.is_relative_to(self.storage):
            raise ValueError('workspace retirement proof escapes storage')
        self._write({**row, 'phase': 'retiring', 'proof': {
            'path': proof.relative_to(self.storage).as_posix(), 'sha256': digest(proof)}})
        self.reconcile(validate_image=validate_image)

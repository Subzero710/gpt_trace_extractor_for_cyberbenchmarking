import json
import os
import shutil
import subprocess
import sys

import pytest

from gpt_trace_transport import resource_inventory as resources


def test_counts_allocations_by_device_and_inode(tmp_path):
    sparse = tmp_path / 'sparse'
    with sparse.open('wb') as stream:
        stream.write(b'first block')
        stream.truncate(8 * 1024**2)
    nested = tmp_path / 'nested'
    nested.mkdir()
    alias = nested / 'alias'
    os.link(sparse, alias)
    independent = nested / 'independent'
    independent.write_bytes(b'first block')
    link = nested / 'symbolic'
    link.symlink_to(sparse)

    result = resources.inventory([tmp_path, nested, sparse], [])
    expected = [tmp_path, nested, sparse, independent, link]
    assert len(result['inodes']) == len(expected)
    assert result['inode_allocated_bytes'] == sum(path.lstat().st_blocks * 512 for path in expected)
    record = next(row for row in result['inodes'] if str(sparse) in row['paths'])
    assert record['paths'] == sorted(map(str, (sparse, alias)))
    assert record['link_count'] == 2
    assert record['allocated_bytes'] < record['apparent_bytes']
    assert resources.physical_bytes([sparse, alias]) == record['allocated_bytes']


def test_does_not_follow_symbolic_directory_entries(tmp_path):
    root = tmp_path / 'root'
    outside = tmp_path / 'outside'
    root.mkdir()
    outside.mkdir()
    (outside / 'outside-file').write_text('outside root')
    link = root / 'symbolic-directory'
    link.symlink_to(outside, target_is_directory=True)

    result = resources.inventory([root], [])

    assert {path for row in result['inodes'] for path in row['paths']} == {str(root), str(link)}


def test_reports_explicit_image_chains_and_virtual_sizes(tmp_path, monkeypatch):
    image = tmp_path / 'active-layer'
    parent = tmp_path / 'parent-layer'
    base = tmp_path / 'base-layer'
    for path in (image, parent, base):
        path.write_text(path.name)
    headers = {
        image: {'format': 'qcow2', 'virtual-size': 4096,
                'backing-filename': parent.name, 'backing-filename-format': 'qcow2'},
        parent: {'format': 'qcow2', 'virtual-size': 8192,
                 'backing-filename': str(base), 'backing-filename-format': 'qcow2'},
        base: {'format': 'qcow2', 'virtual-size': 8192},
    }
    visited = []

    def image_info(path, *, timeout):
        visited.append(path)
        assert timeout == 5
        return headers[path]

    monkeypatch.setattr(resources, 'read_qcow2_info', image_info)
    snapshot = resources.inventory([image], [image, parent], image_timeout=5)

    assert visited == [image, parent, base]
    assert snapshot['images'] == [
        {'path': str(image), 'backing_path': str(parent), 'virtual_bytes': 4096},
        {'path': str(base), 'backing_path': None, 'virtual_bytes': 8192},
        {'path': str(parent), 'backing_path': str(base), 'virtual_bytes': 8192},
    ]
    assert snapshot['inode_allocated_bytes'] == resources.physical_bytes([image, parent, base])


def test_rejects_backing_cycle_even_through_a_hardlink(tmp_path, monkeypatch):
    image = tmp_path / 'image'
    image.touch()
    alias = tmp_path / 'alias'
    os.link(image, alias)
    header = {'format': 'qcow2', 'virtual-size': 4096, 'backing-filename': alias.name,
              'backing-filename-format': 'qcow2'}
    monkeypatch.setattr(resources, 'read_qcow2_info', lambda path, timeout: header)

    with pytest.raises(RuntimeError, match='backing cycle'):
        resources.inventory([], [image], image_timeout=5)


def test_cli_runs_from_source_tree(tmp_path, monkeypatch):
    resources_directory = os.path.dirname(os.path.dirname(resources.__file__))
    monkeypatch.setenv('PYTHONPATH', resources_directory)
    result = subprocess.run([sys.executable, '-m', resources.__name__, str(tmp_path)],
                            capture_output=True, check=True, text=True)

    assert json.loads(result.stdout)['roots'] == [str(tmp_path)]


@pytest.mark.skipif(shutil.which('qemu-img') is None, reason='qemu-img is required')
def test_real_qcow2_backing_chain(tmp_path):
    base = tmp_path / 'base'
    image = tmp_path / 'image'
    subprocess.run(['qemu-img', 'create', '-f', 'qcow2', base.name, '1M'],
                   cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', base.name, image.name],
                   cwd=tmp_path, check=True, capture_output=True)

    result = resources.inventory([], [image], image_timeout=30)

    assert result['images'] == [
        {'path': str(base), 'backing_path': None, 'virtual_bytes': 1024**2},
        {'path': str(image), 'backing_path': str(base), 'virtual_bytes': 1024**2},
    ]
    assert result['inode_allocated_bytes'] == (image.stat().st_blocks + base.stat().st_blocks) * 512

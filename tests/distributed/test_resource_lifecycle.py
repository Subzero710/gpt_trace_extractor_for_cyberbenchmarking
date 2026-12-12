import os
from pathlib import Path
import pytest
from gpt_trace_transport.local_templates import atomic_json
from gpt_trace_transport.resource_lifecycle import metadata_owner, retire_metadata_workspace


def fixture(tmp_path):
    owner = {'operation_id': 'a' * 64, 'attempt': 1, 'round': 0, 'uid': os.geteuid()}
    journal = tmp_path / 'preparations' / owner['operation_id']
    journal.mkdir(parents=True)
    folder = tmp_path / '.native-guest-fixture'
    folder.mkdir()
    atomic_json(folder / 'owner.json', {'schema': 1, 'directory': folder.name, 'owner': owner})
    (folder / 'metadata.qcow2').write_bytes(b'leaf')
    (folder / 'serial.log').write_bytes(b'diagnostic')
    return folder, owner, journal


def test_owned_metadata_guest_is_retired_with_durable_log(tmp_path):
    folder, owner, journal = fixture(tmp_path)
    observed = []
    retire_metadata_workspace(tmp_path, folder, tmp_path / 'base', owner=owner, timeout=10,
        validate_image=lambda *a, **k: observed.append(a))
    assert observed and not folder.exists()
    assert next(journal.glob('*.serial.log')).read_bytes() == b'diagnostic'
    assert len(list(journal.glob('*.retired.json'))) == 1


def test_unverified_or_shared_image_is_not_removed(tmp_path):
    folder, owner, journal = fixture(tmp_path)
    os.link(folder / 'metadata.qcow2', tmp_path / 'another-reference')
    with pytest.raises(ValueError, match='untrusted metadata workspace member'):
        retire_metadata_workspace(tmp_path, folder, tmp_path / 'base', owner=owner, timeout=10)
    assert folder.exists() and not list(journal.iterdir())

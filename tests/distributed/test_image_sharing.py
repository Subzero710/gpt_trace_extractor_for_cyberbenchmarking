import hashlib

import pytest
import build_local_templates as builder


def test_completed_image_is_shared_not_copied(tmp_path):
    donor = tmp_path / 'old.qcow2'
    donor.write_bytes(b'verified image')
    donor.chmod(0o444)
    new = tmp_path / 'new.qcow2'
    sha = hashlib.sha256(donor.read_bytes()).hexdigest()
    builder._link_completed_common(donor, new, sha)
    assert new.samefile(donor)
    assert builder.physical_bytes([donor, new]) == donor.stat().st_blocks * 512
    with pytest.raises(RuntimeError, match='mutation of a shared image'):
        builder._require_private_image(new)
    assert donor.read_bytes() == b'verified image'


def test_link_rejects_mutable_or_wrong_image(tmp_path):
    donor = tmp_path / 'donor.qcow2'
    donor.write_bytes(b'wrong image')
    new = tmp_path / 'new.qcow2'
    with pytest.raises(ValueError):
        builder._link_completed_common(donor, new, None)
    donor.chmod(0o444)
    with pytest.raises(RuntimeError, match='verified identity'):
        builder._link_completed_common(donor, new, hashlib.sha256(b'other').hexdigest())
    assert not new.exists()

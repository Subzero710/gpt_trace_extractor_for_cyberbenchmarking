import hashlib
import os

import pytest
from gpt_trace_transport.result_store import ResultStore


def test_immutable_result_has_one_inode_and_rejects_conflict(tmp_path):
    store = ResultStore(tmp_path)
    identity = hashlib.sha256(b'input context').hexdigest()
    source = tmp_path / 'receipt'
    source.write_bytes(b'validated result')
    source.chmod(0o444)
    sha = hashlib.sha256(source.read_bytes()).hexdigest()
    assert store.find('conda-abi', identity) is None
    entry = store.publish('conda-abi', identity, source, sha, size=source.stat().st_size)
    assert entry.samefile(source)
    assert store.find('conda-abi', identity).samefile(source)
    other = tmp_path / 'different'
    other.write_bytes(b'other result')
    other.chmod(0o444)
    with pytest.raises(ValueError, match='conflicting results'):
        store.publish('conda-abi', identity, other, hashlib.sha256(other.read_bytes()).hexdigest(), size=other.stat().st_size)
    assert store.find('conda-abi', identity).samefile(source)
    assert store.find('conda-abi', hashlib.sha256(b'other inputs').hexdigest()) is None


def test_result_broker_links_only_requested_identity(tmp_path):
    from native_guest_broker import SealedCasLinks
    store = ResultStore(tmp_path)
    identity = hashlib.sha256(b'abi').hexdigest()
    source = tmp_path / 'receipt'
    source.write_bytes(b'proof')
    source.chmod(0o444)
    store.publish('conda-abi', identity, source, hashlib.sha256(b'proof').hexdigest(), size=5)
    stage = tmp_path / 'stage'
    (stage / 'metadata/conda-abi-checkpoints').mkdir(parents=True)
    scope = SealedCasLinks.__new__(SealedCasLinks)
    scope.stage, scope.uid, scope.store = stage, os.geteuid(), store.objects
    assert scope.handle({'lookup_abi_result': identity}) == {'available': True}
    assert (stage / 'metadata/conda-abi-checkpoints' / (identity + '.json')).samefile(source)
    with pytest.raises(ValueError):
        scope.handle({'lookup_abi_result': '../receipt'})

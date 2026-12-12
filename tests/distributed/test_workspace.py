from pathlib import Path
import pytest
from gpt_trace_transport.local_templates import atomic_json
from gpt_trace_transport.workspace import Workspace


def create(image, backing):
    image.write_text(str(backing))


def validate(image, backing):
    assert image.read_text() == str(backing)


def test_workspace_retires_only_after_durable_output(tmp_path):
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    workspace = Workspace(tmp_path, tmp_path / 'scope' / 'active.qcow2', {'task': 'fixture'})
    workspace.allocate(base, create=create, validate_image=validate)
    with pytest.raises(RuntimeError, match='previous workspace'):
        workspace.allocate(base, create=create, validate_image=validate)
    proof = tmp_path / 'completed.json'
    atomic_json(proof, {'sha256': 'fixture'})
    workspace.retire(proof, validate_image=validate)
    assert not workspace.image.exists()
    assert not workspace.journal.exists()
    for _ in range(3):
        workspace.allocate(base, create=create, validate_image=validate)
        workspace.retire(proof, validate_image=validate)
    assert list(workspace.image.parent.iterdir()) == []


def test_workspace_never_removes_unknown_image(tmp_path):
    image = tmp_path / 'active.qcow2'
    image.write_text('unknown')
    workspace = Workspace(tmp_path, image, 'fixture')
    with pytest.raises(RuntimeError, match='unregistered'):
        workspace.reconcile(validate_image=validate)
    assert image.read_text() == 'unknown'


def test_workspace_refuses_shared_inode(tmp_path):
    import os
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    workspace = Workspace(tmp_path, tmp_path / 'active.qcow2', 'fixture')
    workspace.allocate(base, create=create, validate_image=validate)
    os.link(workspace.image, tmp_path / 'reference')
    proof = tmp_path / 'completed.json'
    atomic_json(proof, {'done': True})
    with pytest.raises(RuntimeError, match='exclusively owned'):
        workspace.retire(proof, validate_image=validate)
    assert workspace.image.exists()


def test_retirement_recovers_after_interruption(tmp_path, monkeypatch):
    base = tmp_path / 'base'
    base.write_bytes(b'base')
    base.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'work.qcow2', 'fixture')
    w.allocate(base, create=create, validate_image=validate)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    original = w.reconcile
    def interrupted(**kwargs):
        raise InterruptedError('simulated stop after retirement publication')
    monkeypatch.setattr(w, 'reconcile', interrupted)
    with pytest.raises(InterruptedError):
        w.retire(proof, validate_image=validate)
    assert w.image.exists() and w.journal.exists()
    monkeypatch.setattr(w, 'reconcile', original)
    assert w.reconcile(validate_image=validate) is None
    assert not w.image.exists() and not w.journal.exists()


def test_completed_historical_workspace_retirement_is_recoverable(tmp_path, monkeypatch):
    base = tmp_path / 'base'
    base.write_text('base')
    base.chmod(0o444)
    w = Workspace(tmp_path, tmp_path / 'warm.retry-1.qcow2', {'task': 'fixture'})
    create(w.image, base)
    assert w.adopt_completed(base, validate_image=validate)
    proof = tmp_path / 'done.json'
    atomic_json(proof, {'verified': True})
    original = w.reconcile
    def interrupted(**kwargs):
        raise InterruptedError('retirement interrupted')
    monkeypatch.setattr(w, 'reconcile', interrupted)
    with pytest.raises(InterruptedError):
        w.retire(proof, validate_image=validate)
    monkeypatch.setattr(w, 'reconcile', original)
    assert not w.adopt_completed(base, validate_image=validate)
    assert not w.image.exists() and not w.journal.exists()

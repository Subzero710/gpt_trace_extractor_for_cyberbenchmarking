"""Storage admission precedes control-host benchmark acquisition."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import os
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'shared'), str(ROOT / 'apps/workstation-broker/src')]
from gpt_trace_transport import local_templates as local
from workstation_broker import preparation as jobs

spec = importlib.util.spec_from_file_location('storage_dispatch', ROOT / 'scripts/distributed.py')
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)


@pytest.fixture
def manager(tmp_path):
    obj = jobs.PreparationManager.__new__(jobs.PreparationManager)
    obj.source_root = ROOT
    obj.base = tmp_path / 'base.qcow2'
    obj.template_root = tmp_path / 'templates'
    obj.root = tmp_path / 'preparations'
    obj.root.mkdir()
    obj.deployment = {'control_id': 'test-control', 'execution_id': 'test-execution'}
    obj.lock = contextlib.nullcontext
    obj._read = Mock(return_value=None)
    obj._write = Mock(side_effect=AssertionError('unexpected state mutation'))
    return obj


@pytest.fixture
def minimum():
    return tomllib.loads((ROOT / 'config/preparation.toml').read_text())['build']['free_space_gib'] * 1024**3


def disk_usage(monkeypatch, manager, free):
    def usage(path):
        assert path == manager.base.parent
        return SimpleNamespace(free=free)
    monkeypatch.setattr(jobs.shutil, 'disk_usage', usage)


@pytest.mark.parametrize('delta', [-1, 0, 1])
def test_exact_threshold_on_execution_storage(manager, minimum, monkeypatch, delta):
    disk_usage(monkeypatch, manager, minimum + delta)
    assert manager.storage_capacity() == {
        'path': str(manager.base.parent), 'free_bytes': minimum + delta, 'minimum_bytes': minimum}
    if delta < 0:
        with pytest.raises(RuntimeError, match='safety margin reached before preparation'):
            manager.require_storage_capacity()
    else:
        manager.require_storage_capacity()


def test_status_includes_fresh_measurement_before_first_attempt(manager, minimum, monkeypatch):
    operation = hashlib.sha256(b'operation').hexdigest()
    disk_usage(monkeypatch, manager, minimum - 1)
    first = manager.status({'operation_id': operation})
    assert first['phase'] == 'not_started'
    assert first['storage_capacity']['free_bytes'] == minimum - 1
    disk_usage(monkeypatch, manager, minimum + 1)
    assert manager.status({'operation_id': operation})['storage_capacity']['free_bytes'] == minimum + 1
    manager._write.assert_not_called()


def test_admission_rechecks_storage_under_build_slot_before_creating_attempt(manager, minimum, monkeypatch):
    expected = {'fixture': True}
    manager.expected = lambda: expected
    operation = hashlib.sha256(local.canonical(expected)).hexdigest()
    manager._lock_file = lambda name: os.open(manager.root / name, os.O_CREAT | os.O_RDWR, 0o600)
    monkeypatch.setattr(jobs.JobScope, 'audit_unknown', lambda states: None)
    spawn = Mock(side_effect=AssertionError('must not spawn'))
    monkeypatch.setattr(jobs.subprocess, 'Popen', spawn)
    disk_usage(monkeypatch, manager, minimum - 1)
    with pytest.raises(RuntimeError, match='safety margin reached before preparation'):
        manager.start({'operation_id': operation, 'compatibility': expected, 'retry': False})
    spawn.assert_not_called()
    manager._write.assert_not_called()
    assert not (manager.root / operation).exists()


def test_worker_rechecks_before_acquisition(manager, minimum, monkeypatch):
    disk_usage(monkeypatch, manager, minimum - 1)
    with pytest.raises(RuntimeError, match='safety margin reached before preparation'):
        jobs._prepare(manager, {})
    assert not (manager.base.parent / 'dependency-pool').exists()


@pytest.fixture
def control(tmp_path, monkeypatch, minimum):
    # Model only the remote transport and verified contract. The production
    # control-host orchestration, phase decisions and storage gate run as-is.
    recipe = {'coverage': {'tasks': 1, 'repos': 1, 'conda_recipes': 1}}
    expected = {**recipe, 'golden_dependency': {
        'schema': 1, 'npm_version': '10.9.9',
        'apt_package_manifest_sha256': hashlib.sha256(b'apt').hexdigest(),
        'target_environment': {'schema': 2, 'source': 'verified-target-interpreter',
            'interpreter_sha256': hashlib.sha256(b'python').hexdigest(),
            'tags': ['py3-none-any'], 'markers': {'python_full_version': '3.8.20'}}}}
    operation = hashlib.sha256(local.canonical(expected)).hexdigest()
    cfg = {'deployment': {'control_id': 'test-control', 'execution_id': 'test-execution'}}
    identity = {'operation_id': operation, 'deployment': cfg['deployment']}
    events = []
    states = []
    admission = {}
    def read(_cfg, action, payload=None, **kwargs):
        events.append(action)
        if action == 'probe': return {'status': 'ok'}
        if action == 'template_preparation_probe': return {**identity, 'compatibility': expected}
        assert action == 'template_preparation_status'
        state = states.pop(0)
        admission.clear()
        admission.update(state)
        return {**identity, **state}
    def mutate(_cfg, action, payload, **kwargs):
        events.append(action)
        if action == 'template_preparation_preflight':
            return {**identity, 'storage_capacity': admission.get('storage_capacity')}
        assert action == 'prepare_templates'
        return {'phase': 'starting'}
    (tmp_path / 'config').mkdir()
    (tmp_path / 'config/preparation.toml').write_bytes((ROOT / 'config/preparation.toml').read_bytes())
    monkeypatch.setattr(dispatch, 'ROOT', tmp_path)
    monkeypatch.setattr(local, 'pool_contract', lambda root: recipe)
    monkeypatch.setattr(dispatch, 'broker_read_resilient', read)
    monkeypatch.setattr(dispatch, 'broker', mutate)
    capacity = {'path': str(tmp_path), 'free_bytes': minimum, 'minimum_bytes': minimum}
    ready = {'phase': 'ready', 'result': {'kind': 'download-only-pool', 'complete': True,
             **recipe['coverage'], 'runtime_integrated': True, 'prepared_setups': True,
             'generation': hashlib.sha256(b'generation').hexdigest()}}
    return SimpleNamespace(cfg=cfg, states=states, events=events, capacity=capacity,
                           ready=ready, fetch=lambda: events.append('source-acquisition'))


@pytest.mark.parametrize('phase', ['not_started', 'failed', 'interrupted', 'canceled'])
def test_low_storage_stops_before_source_fetch_or_worker_start(control, phase):
    control.states.append({'phase': phase, 'storage_capacity': {
        **control.capacity, 'free_bytes': control.capacity['minimum_bytes'] - 1}})
    with pytest.raises(RuntimeError, match='safety margin reached before benchmark acquisition'):
        dispatch.preparation_fetch(control.cfg, fetch_source=control.fetch)
    assert 'source-acquisition' not in control.events
    assert 'prepare_templates' not in control.events


@pytest.mark.parametrize('capacity', [None, {}, {'path': '/', 'free_bytes': True, 'minimum_bytes': 1}])
def test_missing_or_malformed_capacity_fails_closed(control, capacity):
    control.states.append({'phase': 'not_started', 'storage_capacity': capacity})
    with pytest.raises(RuntimeError, match='missing or invalid execution host storage capacity proof'):
        dispatch.preparation_fetch(control.cfg, fetch_source=control.fetch)
    assert 'source-acquisition' not in control.events
    assert 'prepare_templates' not in control.events


def test_source_fetch_occurs_only_after_valid_storage_proof(control):
    control.states.extend([{'phase': 'not_started', 'storage_capacity': control.capacity}, control.ready])
    dispatch.preparation_fetch(control.cfg, fetch_source=control.fetch)
    assert control.events == ['probe', 'template_preparation_probe', 'template_preparation_status',
                              'template_preparation_preflight', 'source-acquisition', 'prepare_templates', 'template_preparation_status']


@pytest.mark.parametrize('running', [False, True])
def test_rediscovery_and_ready_do_not_require_new_storage_admission(control, running):
    if running:
        control.states.append({'phase': 'running', 'attempt': 1})
    control.states.append(control.ready)
    dispatch.preparation_fetch(control.cfg, fetch_source=control.fetch)
    assert 'source-acquisition' not in control.events
    assert 'prepare_templates' not in control.events


def test_admission_accounts_for_known_missing_payload(manager, minimum, monkeypatch):
    disk_usage(monkeypatch, manager, minimum + 100)
    manager.require_storage_capacity(additional_bytes=100)
    with pytest.raises(RuntimeError, match='additional=101'):
        manager.require_storage_capacity(additional_bytes=101)


def test_preflight_reconciles_before_measuring(manager, minimum, monkeypatch):
    expected = {'fixture': True}
    manager.expected = lambda: expected
    manager._lock_file = lambda name: os.open(manager.root / name, os.O_CREAT | os.O_RDWR, 0o600)
    monkeypatch.setattr(jobs.JobScope, 'audit_unknown', lambda states: None)
    events = []
    monkeypatch.setattr(jobs, '_reconcile_metadata_workspaces', lambda *_: events.append('reconcile'))
    def usage(path):
        assert path == manager.base.parent and events == ['reconcile']
        return SimpleNamespace(free=minimum + 1)
    monkeypatch.setattr(jobs.shutil, 'disk_usage', usage)
    operation = hashlib.sha256(local.canonical(expected)).hexdigest()
    result = manager.preflight({'operation_id': operation})
    assert result['storage_capacity']['free_bytes'] == minimum + 1
    manager._write.assert_not_called()


def test_preflight_refuses_active_build(manager, monkeypatch):
    import fcntl
    expected = {'fixture': True}
    manager.expected = lambda: expected
    manager._lock_file = lambda name: os.open(manager.root / name, os.O_CREAT | os.O_RDWR, 0o600)
    retire = Mock(side_effect=AssertionError('active build must not be reconciled'))
    monkeypatch.setattr(jobs, '_reconcile_metadata_workspaces', retire)
    fd = manager._lock_file('build-slot.lock')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(RuntimeError, match='active; preflight blocked'):
            manager.preflight({'operation_id': hashlib.sha256(local.canonical(expected)).hexdigest()})
    finally:
        os.close(fd)
    retire.assert_not_called()


def test_fresh_admission_supersedes_stale_low_space_status(control, monkeypatch):
    original = dispatch.broker
    def mutate(cfg, action, payload, **kwargs):
        result = original(cfg, action, payload, **kwargs)
        if action == 'template_preparation_preflight':
            return {**result, 'storage_capacity': control.capacity}
        return result
    monkeypatch.setattr(dispatch, 'broker', mutate)
    control.states.extend([{'phase': 'not_started', 'storage_capacity': {
        **control.capacity, 'free_bytes': control.capacity['minimum_bytes'] - 1}}, control.ready])
    dispatch.preparation_fetch(control.cfg, fetch_source=control.fetch)
    assert control.events.index('template_preparation_preflight') < control.events.index('source-acquisition')

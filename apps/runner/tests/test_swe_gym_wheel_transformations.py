from __future__ import annotations

import base64
import copy
import csv
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import venv
import zipfile
from pathlib import Path

import pytest
from packaging.requirements import Requirement


RUNTIME = Path(__file__).resolve().parents[1] / 'src/gpt_trace_runner/superbench/adapters/swe_gym/guest_runtime.py'
spec = importlib.util.spec_from_file_location('wheel_transformation_runtime', RUNTIME)
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


def fixture_wheel(directory):
    info = 'fixture_dependency-1.0.dist-info/'
    entries = {
        info + 'METADATA': b'Metadata-Version: 2.1\nName: fixture-dependency\nVersion: 1.0\n',
        info + 'WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
        info + 'entry_points.txt': b'[console_scripts]\nfixture-cli = fixture_dependency:main\nfixture-other = fixture_dependency:main\n',
        'fixture_dependency/__init__.py': b'def main():\n    print("fixture")\n',
    }
    record = io.StringIO(newline='')
    writer = csv.writer(record)
    for name, contents in entries.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(contents).digest()).decode().rstrip('=')
        writer.writerow((name, 'sha256=' + digest, len(contents)))
    writer.writerow((info + 'RECORD', '', ''))
    entries[info + 'RECORD'] = record.getvalue().encode()
    path = directory / 'fixture_dependency-1.0-py3-none-any.whl'
    with zipfile.ZipFile(path, 'w') as archive:
        for name, contents in entries.items():
            archive.writestr(name, contents)
    return path


def subprocess_env():
    env = dict(os.environ)
    env.update(PIP_NO_INDEX='1', PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK='1')
    return env


def execute(prefix, *args, env=None, cwd=None):
    result = subprocess.run([str(prefix / 'bin/python'), *args], env=env or subprocess_env(), cwd=cwd,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert result.returncode == 0, result.stdout.decode(errors='replace')
    return result.stdout


@pytest.fixture(scope='module')
def real_install(tmp_path_factory):
    folder = tmp_path_factory.mktemp('actual-wheel-installation')
    prefix = folder / 'prefix'
    venv.EnvBuilder(with_pip=True).create(prefix)
    archive = fixture_wheel(folder)
    capture = folder / 'capture'
    with runtime._capture_pip_installations(prefix, capture, subprocess_env()) as env:
        execute(prefix, '-m', 'pip', 'install', '--no-deps', str(archive), env=env)
    receipt_path = capture / 'receipts/fixture-dependency.json'
    receipt = json.loads(receipt_path.read_bytes())
    return prefix, archive, capture, receipt_path, receipt


def check(prefix, capture):
    return runtime._captured_install_wheel(prefix, capture, 'fixture-dependency',
                                          Requirement('fixture-dependency==1.0'), tags={'py3-none-any'})


def test_pip_install_without_transformation(real_install):
    prefix, archive, capture, receipt_path, receipt = real_install
    assert receipt['transformations'] == []
    assert check(prefix, capture)[1].read_bytes() == archive.read_bytes()
    assert not list(prefix.rglob('gpttrace-capture-*.pth'))


def state(contents):
    return {'signature': 'sha256=' + base64.urlsafe_b64encode(hashlib.sha256(contents).digest()).decode().rstrip('='),
            'size': len(contents)}


def synthetic_history(real_install, tmp_path):
    # Exercise the independent ledger verifier without requiring a legacy
    # Setuptools release on the test host. The integration test below uses it.
    prefix, archive, capture, receipt_path, receipt = real_install
    target = tmp_path / 'prefix'
    shutil.copytree(prefix, target, symlinks=True)
    directory = tmp_path / 'capture'
    shutil.copytree(capture, directory)
    path = directory / 'receipts' / receipt_path.name
    row = copy.deepcopy(receipt)
    script = target / row['scripts'] / 'fixture-cli'
    original = script.read_bytes()
    changed = b'#!/usr/bin/env python\nprint("generated fixture")\n'
    entry = {'group': 'console_scripts', 'name': script.name, 'module': 'fixture_dependency', 'attr': 'main', 'extras': []}
    generator = {'distribution': 'setuptools', 'version': 'fixture', 'writer': 'fixture.Writer', 'files': {'fixture': 'a' * 64}}
    event = {'path': script.relative_to(target).as_posix(), 'before': state(original), 'after': state(changed),
             'phase': 'repo_setup', 'entry_point': entry, 'generator': generator}
    row['transformations'] = [event, {**copy.deepcopy(event), 'before': state(changed), 'phase': 'eval_setup'}]
    script.write_bytes(changed)
    path.write_text(json.dumps(row))
    return target, directory, path, row, script


def test_continuous_transformation_keeps_original_archive(real_install, tmp_path):
    prefix, capture, _, row, _ = synthetic_history(real_install, tmp_path)
    result = check(prefix, capture)
    assert result is not None
    assert result[2]['sha256'] == row['sha256']
    assert hashlib.sha256((prefix / row['record']).read_bytes()).hexdigest() == row['record_sha256']


@pytest.mark.parametrize('change', ['before', 'path', 'entry_point', 'phase', 'generator', 'missing_event'])
def test_unproved_transformation_rejected(real_install, tmp_path, change):
    prefix, capture, path, row, script = synthetic_history(real_install, tmp_path)
    first, second = row['transformations']
    if change == 'before':
        second['before'] = state(b'not the previous state')
    elif change == 'path':
        first['path'] = row['record']
    elif change == 'entry_point':
        first['entry_point']['attr'] = 'another_function'
    elif change == 'phase':
        first['phase'], second['phase'] = second['phase'], first['phase']
    elif change == 'generator':
        first['generator']['files'] = {'fixture': 'invalid'}
    else:
        row['transformations'] = []
    path.write_text(json.dumps(row))
    with pytest.raises(RuntimeError):
        check(prefix, capture)


@pytest.mark.parametrize('member', ['script', 'module', 'record', 'archive'])
def test_other_mutations_are_not_exempted(real_install, tmp_path, member):
    prefix, capture, _, row, script = synthetic_history(real_install, tmp_path)
    targets = {'script': script, 'module': (prefix / row['record']).parent.parent / 'fixture_dependency/__init__.py',
               'record': prefix / row['record'], 'archive': capture / 'objects' / row['sha256']}
    with targets[member].open('ab') as stream:
        stream.write(b'changed')
    with pytest.raises(RuntimeError):
        check(prefix, capture)


@pytest.fixture(scope='module')
def legacy_setuptools_wheel():
    value = os.environ.get('GPTTRACE_TEST_LEGACY_SETUPTOOLS_WHEEL')
    if not value:
        pytest.skip('provide a local wheel with the legacy Setuptools develop command')
    path = Path(value).resolve(strict=True)
    assert path.is_file() and path.suffix == '.whl'
    return path


def test_real_develop_and_independent_offline_replay(tmp_path, monkeypatch, legacy_setuptools_wheel):
    prefix = tmp_path / 'prefix'
    archive = fixture_wheel(tmp_path)
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'setup.py').write_text('from setuptools import setup\nsetup(name="fixture-consumer", version="1.0", '
                                     'py_modules=["consumer"], install_requires=["fixture-dependency==1.0"])\n')
    (project / 'consumer.py').write_text('VALUE = 1\n')
    item = {'instance_id': 'fixture'}
    root = tmp_path / 'runtime'
    (root / 'task-provenance').mkdir(parents=True)
    monkeypatch.setattr(runtime, 'ROOT', root)

    def install(directory):
        venv.EnvBuilder(with_pip=True).create(prefix)
        execute(prefix, '-m', 'pip', 'install', '--no-deps', str(legacy_setuptools_wheel))
        env = subprocess_env()
        with runtime._capture_pip_installations(prefix, directory, env, phase='repo_setup') as observed:
            execute(prefix, '-m', 'pip', 'install', '--no-deps', str(archive), env=observed)
            before = (prefix / 'bin/fixture-cli').read_bytes()
            execute(prefix, 'setup.py', 'develop', '--index-url', tmp_path.as_uri(), env=observed, cwd=project)
        after = (prefix / 'bin/fixture-cli').read_bytes()
        assert before != after
        with runtime._capture_pip_installations(prefix, directory, env, phase='eval_setup') as observed:
            execute(prefix, 'setup.py', 'develop', '--index-url', tmp_path.as_uri(), env=observed, cwd=project)
        assert (prefix / 'bin/fixture-cli').read_bytes() == after
        assert execute(prefix, '-c', 'import fixture_dependency; fixture_dependency.main()').strip() == b'fixture'
        row = json.loads((directory / 'receipts/fixture-dependency.json').read_bytes())
        events = row['transformations']
        assert len(events) == 4
        for name in ('fixture-cli', 'fixture-other'):
            first, second = [event for event in events if Path(event['path']).name == name]
            assert first['phase'] == 'repo_setup' and second['phase'] == 'eval_setup'
            assert first['after'] == second['before'] == second['after']
            assert first['before'] != first['after']
            assert first['generator']['distribution'] == 'setuptools'
        assert check(prefix, directory)[1].read_bytes() == archive.read_bytes()
        return row

    warm = tmp_path / 'warm'
    expected = install(warm)
    requirements = tmp_path / 'resolved-requirements.txt'
    requirements.write_text('fixture-dependency==1.0\n')
    wheelhouse = root / 'wheelhouse' / item['instance_id']
    wheelhouse.mkdir(parents=True)
    monkeypatch.setattr(runtime, 'runtime_environment', lambda *_args, **_kwargs: subprocess_env())
    monkeypatch.setattr(runtime, '_activated_capture_environment', lambda _prefix, env, **_kwargs: env)
    monkeypatch.setattr(runtime, '_shared_warm_cache', lambda: None)
    monkeypatch.setattr(runtime, '_capture_missing_install_artifacts',
                        lambda *_args: pytest.fail('an observed installation must not rebuild its wheel'))
    verified = {}
    result = runtime._capture_install_artifacts(item, prefix, requirements, wheelhouse, {},
                                               installed_capture=warm, verified_receipts=verified)
    assert verified == {'fixture-dependency': expected}
    assert result == {archive.name: {'sha256': expected['sha256'], 'size': expected['size']}}
    assert (wheelhouse / archive.name).read_bytes() == archive.read_bytes()
    runtime._bind_wheel_provenance(verified, result)
    runtime._durable_json(runtime._wheel_provenance_path(item), {'schema': 1, 'receipts': verified})
    shutil.rmtree(prefix)
    replay = tmp_path / 'replay'
    assert install(replay) == expected
    runtime._verify_replayed_wheels(item, prefix, replay)
    path = replay / 'receipts/fixture-dependency.json'
    row = json.loads(path.read_bytes())
    row['transformations'].pop()  # Identical bytes, but a missing observed write.
    path.write_text(json.dumps(row))
    with pytest.raises(RuntimeError, match='transformation provenance differs'):
        runtime._verify_replayed_wheels(item, prefix, replay)
    path.write_text(json.dumps(expected))
    with (prefix / 'bin/fixture-cli').open('ab') as stream:
        stream.write(b'\n# unobserved change\n')
    with runtime._capture_pip_installations(prefix, replay, subprocess_env(), phase='eval_setup') as observed:
        result = subprocess.run([str(prefix / 'bin/python'), 'setup.py', 'develop', '--index-url', tmp_path.as_uri()],
                                cwd=project, env=observed, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert result.returncode != 0
    assert b'entry-point changed before observed transformation' in result.stdout


def test_frozen_provenance_binds_exported_wheel_identity(real_install, tmp_path, monkeypatch):
    prefix, archive, capture, _, row = real_install
    item = {'instance_id': 'fixture'}
    root = tmp_path / 'root'
    (root / 'task-provenance').mkdir(parents=True)
    monkeypatch.setattr(runtime, 'ROOT', root)
    with pytest.raises(RuntimeError, match='missing frozen installed wheel provenance'):
        runtime._read_wheel_provenance(item)
    proof = {'schema': 1, 'receipts': {row['name']: row}}
    runtime._durable_json(runtime._wheel_provenance_path(item), proof)
    receipts = runtime._read_wheel_provenance(item)
    manifest = {row['filename']: {'sha256': row['sha256'], 'size': row['size']}}
    runtime._bind_wheel_provenance(receipts, manifest)
    with pytest.raises(RuntimeError, match='differs from exported wheel manifest'):
        runtime._bind_wheel_provenance(receipts, {})
    wrong = copy.deepcopy(manifest)
    wrong[row['filename']]['sha256'] = '0' * 64
    with pytest.raises(RuntimeError, match='differs from exported wheel manifest'):
        runtime._bind_wheel_provenance(receipts, wrong)
    wheelhouse = root / 'wheelhouse' / item['instance_id']
    wheelhouse.mkdir(parents=True)
    shutil.copyfile(archive, wheelhouse / archive.name)
    runtime._verify_frozen_wheel_payloads(item, prefix)
    with (wheelhouse / archive.name).open('ab') as stream:
        stream.write(b'corrupt')
    with pytest.raises(RuntimeError, match='shared wheel object differs'):
        runtime._verify_frozen_wheel_payloads(item, prefix)


def test_observer_source_is_compatible_with_oldest_supported_python():
    import ast
    ast.parse(runtime._PIP_INSTALL_CAPTURE, feature_version=(3, 8))

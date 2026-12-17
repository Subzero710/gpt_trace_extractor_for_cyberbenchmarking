from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import venv
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('pool_native_transactions', ROOT / 'scripts/superbench_pool.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)


def wheel(folder, name, version, requirements=()):
    filename = f'{name}-{version}-py3-none-any.whl'
    info = f'{name}-{version}.dist-info'
    files = {
        f'{name}/__init__.py': f'__version__ = {version!r}\n'.encode(),
        f'{info}/METADATA': ('Metadata-Version: 2.1\nName: ' + name + '\nVersion: ' + version + '\n'
                            + ''.join('Requires-Dist: ' + req + '\n' for req in requirements)).encode(),
        f'{info}/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    }
    rows = [f'{path},sha256={base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")},{len(raw)}\n'
            for path, raw in files.items()]
    files[f'{info}/RECORD'] = (''.join(rows) + f'{info}/RECORD,,\n').encode()
    target = folder / filename
    with zipfile.ZipFile(target, 'w') as archive:
        for path, raw in files.items():
            archive.writestr(path, raw)
    sha = hashlib.sha256(target.read_bytes()).hexdigest()
    return {'name': name, 'version': version, 'kind': 'wheel', 'filename': filename,
            'sha256': sha, 'url': 'https://files.pythonhosted.org/packages/' + filename}


def install(key, options=(), mode='registry'):
    return {'action': 'install', 'group': key, 'options': list(options), 'mode': mode}


def test_runtime_actions_keep_order_and_do_not_create_implicit_project_install():
    commands = ['pip install a==1; python setup.py develop; pip install -U b; '
                'pip uninstall a -y; pip install a==1; pip install --no-deps -e .']
    normal = pool.pip_commands(commands)[-1]
    steps = pool.pip_commands(commands, native_actions=True)[-1]
    assert len(normal) == 4
    assert [row['action'] for row in steps] == ['install', 'legacy-project', 'install', 'uninstall', 'install', 'install']
    assert steps[2]['options'] == ['-U']
    assert steps[3]['names'] == ['a']
    assert steps[0]['requirements'] == steps[4]['requirements'] == {'a==1'}
    assert steps[5]['options'] == ['--no-deps']
    assert pool.pip_commands(['python setup.py develop --no-deps'], native_actions=True)[-1] == []
    assert pool.pip_commands(['python setup.py egg_info'], native_actions=True)[-1] == []


def catalogue(packages, *, conflicting=False):
    target = {'test': 'target'}
    one, two, consumer, metadata, build = packages
    groups = {key: {'target': target, 'requirements': requirements, 'constraints': [], 'no_deps': False}
              for key, requirements in [('first', ['runtime==1']), ('consumer', ['consumer']),
                                        ('last', ['runtime==2']), ('metadata', ['metadata']), ('build', ['build'])]}
    choices = {'first': [one, two] if conflicting else [one], 'consumer': [consumer, two],
               'last': [two], 'metadata': [metadata], 'build': [build]}
    catalog = {'schema': 3, 'operation_id': 'fixture', 'roots': ['first', 'consumer', 'last', 'metadata'],
               'groups': groups, 'candidates': {key: [{'status': 'planned', 'packages': rows,
                    'build_groups': ['build'] if key == 'consumer' else []}] for key, rows in choices.items()}}
    actions = [install('first'), install('consumer'), install('last'), install('first')]
    task_plan = {'task': {'target': target, 'env_hash': 'env', 'pip_plan': 'metadata',
                         'pip_steps': ['first', 'consumer', 'last', 'first', 'metadata'],
                         'environment_pip_steps': [], 'native_pip_actions': actions}}
    return catalog, task_plan


def test_scope_distinguishes_transactions_from_archive_union(tmp_path):
    packages = [wheel(tmp_path, name, version, requirements) for name, version, requirements in
                [('runtime', '1', []), ('runtime', '2', []), ('consumer', '1', ['runtime>=1']),
                 ('metadata', '1', []), ('build', '1', [])]]
    catalog, task_plan = catalogue(packages)
    contexts = pool._native_loading_recipe_contexts(catalog, task_plan, {})
    scope, populations = next(iter(contexts['task'].items()))
    context, = populations.values()
    assert context['conflicts'] == []
    assert [row['group'] for row in context['transactions']] == ['first', 'consumer', 'last', 'first']
    assert {row['name'] for row in context['packages']} == {'runtime', 'consumer'}
    assert {row['filename']: row['sha256'] for row in context['wheelhouse']} == {
        row['filename']: row['sha256'] for row in packages}
    assert scope == pool.pip_assignment_identity({row['filename']: row['sha256'] for row in packages})
    assert context['excluded_steps'] == ['metadata']
    catalog, task_plan = catalogue(packages, conflicting=True)
    context, = next(iter(pool._native_loading_recipe_contexts(catalog, task_plan, {})['task'].values())).values()
    assert context['conflicts'] == ['first:runtime']


def test_real_offline_pip_replay_preserves_satisfied_versions_and_observes_replacement(tmp_path, monkeypatch):
    wheelhouse = tmp_path / 'wheelhouse'
    wheelhouse.mkdir()
    packages = [wheel(wheelhouse, name, version, requirements) for name, version, requirements in
                [('runtime', '1', []), ('runtime', '2', []), ('consumer', '1', ['runtime>=1']),
                 ('metadata', '1', []), ('build', '1', [])]]
    catalog, task_plan = catalogue(packages)
    context, = next(iter(pool._native_loading_recipe_contexts(catalog, task_plan, {})['task'].values())).values()
    # The closure for consumer independently selected runtime 2, but the
    # actual command must retain the already installed satisfying version 1.
    context['transactions'].insert(3, {'action': 'uninstall', 'names': ['runtime']})
    prefix = tmp_path / 'prefix'
    venv.EnvBuilder(with_pip=True).create(prefix)
    python = prefix / 'bin/python'
    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    env = {**os.environ, 'PIP_CONFIG_FILE': os.devnull, 'PIP_NO_INDEX': '1',
           'PIP_DISABLE_PIP_VERSION_CHECK': '1', 'PIP_NO_CACHE_DIR': '1'}
    def run(argv, runtime, *, interpreter=None):
        assert interpreter == python
        assert '--force-reinstall' not in argv
        return subprocess.check_output([str(value) for value in argv], env=env, stderr=subprocess.PIPE)
    monkeypatch.setattr(pool, '_native_run', run)
    receipts, installed = pool._replay_native_pip_transactions(python, {}, wheelhouse, context, scratch)
    assert [receipt['after'].get('runtime') for receipt in receipts] == ['1', '1', '2', None, '1']
    assert receipts[1]['installed'] == {'consumer': {'sha256': packages[2]['sha256'], 'version': '1'}}
    assert receipts[2]['installed'] == {'runtime': {'sha256': packages[1]['sha256'], 'version': '2'}}
    assert installed['runtime'] == '1'
    assert installed['consumer'] == '1'
    assert 'metadata' not in installed and 'build' not in installed
    # Neither a forged archive digest nor an unexpected population can become a receipt.
    report = json.loads((scratch / 'install-2.json').read_bytes())
    report['install'][0]['download_info']['archive_info']['hashes']['sha256'] = '0' * 64
    with pytest.raises(RuntimeError, match='differs from admitted archive'):
        pool._native_replay_install_receipt(report, wheelhouse, packages, receipts[2]['after'])


def test_guest_distinguishes_resolution_rejection_from_execution_failure(tmp_path, capsys):
    import contextlib
    import sys

    prefix = tmp_path / 'prefix'
    venv.EnvBuilder(with_pip=True).create(prefix)
    python = prefix / 'bin/python'
    exchange = tmp_path / 'exchange'
    local = tmp_path / 'local'
    exchange.mkdir()
    local.mkdir()
    wheelhouse = exchange / 'wheelhouse'
    wheelhouse.mkdir()
    transport = pool._native_guest_module()
    active = set()
    observed = []

    @contextlib.contextmanager
    def observe(label, *, limit=None, supervised=False):
        observed.append((label, supervised))
        token = object()
        active.add(token)
        try:
            yield
        finally:
            active.remove(token)

    class LocalGuest:
        def __init__(self):
            self.children = {}

        def start(self, command):
            index = command.index('/usr/bin/python3')
            process = subprocess.Popen([sys.executable, *command[index+1:]],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.children[process.pid] = process
            return process.pid

        def status(self, pid):
            status = self.children[pid].poll()
            return {'exited': status is not None, 'exitcode': status}

        def run(self, command):
            subprocess.run(command, check=True, timeout=10)

    client = transport.NativeGuestClient('unused', ROOT, os.getuid(), os.getgid(), local,
                                         limit=180, cadence=0.01, operation=observe)
    client.agent = LocalGuest()
    context = {'kind': 'native-loading-transaction', 'env_hash': 'fixture',
               'transaction': 0, 'action': install('missing')}
    runtime = {'root': exchange, 'env': {'PATH': '/usr/bin:/bin', 'HOME': str(local),
               'PIP_CONFIG_FILE': os.devnull, 'PIP_NO_INDEX': '1', 'LANG': 'C.UTF-8'},
               '_native_source_context': context}
    argv = [python, '-m', 'pip', 'install', '--no-index', '--find-links', wheelhouse]
    with pytest.raises(transport.NativePipTransactionRejected) as error:
        client.run([*argv, 'fixture-absent==1'], runtime, interpreter=python)
    assert error.value.exit_code == 1 and error.value.context == context
    with pytest.raises(RuntimeError) as error:
        client.run([*argv, '--not-a-pip-option'], runtime, interpreter=python)
    assert not isinstance(error.value, transport.NativePipTransactionRejected)
    assert not active
    assert all(process.poll() == 0 for process in client.agent.children.values())
    assert any(label.startswith('guest: Pip main process') and supervised for label, supervised in observed)
    evidence = capsys.readouterr().err
    assert 'target command evidence:' in evidence
    assert 'operations.jsonl:' in evidence
    assert 'output.log:' in evidence
    assert 'fixture-absent==1' in evidence
    assert not list(exchange.glob('guest-command-*'))

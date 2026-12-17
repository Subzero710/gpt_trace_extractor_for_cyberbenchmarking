"""Exercise the production native Git command and guest evidence transport."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

import native_guest_execution as transport
import superbench_pool as pool


ROOT = Path(__file__).resolve().parents[2]
MARKER = '[pool] native Git failure evidence: '


def git(*args):
    return subprocess.check_output(['git', *map(str, args)], text=True,
                                   stderr=subprocess.STDOUT, timeout=30).strip()


@pytest.fixture
def repositories(tmp_path):
    source = tmp_path / 'source'
    git('init', '-q', source)
    git('-C', source, 'config', 'user.name', 'Generated fixture')
    git('-C', source, 'config', 'user.email', 'fixture@example.invalid')
    commits = []
    for value in ('first', 'second'):
        (source / 'fixture.txt').write_text(value)
        git('-C', source, 'add', '.')
        git('-C', source, 'commit', '-qm', value)
        commits.append(git('-C', source, 'rev-parse', 'HEAD'))
    mirror = tmp_path / 'mirror.git'
    git('init', '--bare', '-q', mirror)
    for commit in commits:
        git('--git-dir', mirror, 'fetch', '-q', '--depth=1', source.as_uri(), commit)
    git('--git-dir', mirror, 'update-ref', 'refs/heads/gpttrace-pinned-' + commits[-1], commits[-1])
    git('--git-dir', mirror, 'symbolic-ref', 'HEAD', 'refs/heads/gpttrace-pinned-' + commits[-1])
    assert git('--git-dir', mirror, 'cat-file', '-t', commits[0] + '^{tree}') == 'tree'
    return mirror, commits


class LocalAgent:
    """Use actual guest entrypoint subprocesses, without requiring KVM in CI."""
    def __init__(self):
        self.children = {}

    def start(self, command):
        index = command.index('/usr/bin/python3')
        process = subprocess.Popen([sys.executable, *command[index+1:]],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.children[process.pid] = process
        return process.pid

    def status(self, pid):
        code = self.children[pid].poll()
        return {'exited': code is not None, 'exitcode': code}

    def run(self, command):
        subprocess.run(command, check=True, timeout=10)


@pytest.fixture
def native_runtime(tmp_path):
    root = tmp_path / 'exchange'; root.mkdir()
    local = tmp_path / 'guest-local'; local.mkdir()
    active = set()

    @contextlib.contextmanager
    def observe(label, *, limit=None, supervised=False):
        assert isinstance(supervised, bool)
        token = object()
        active.add(token)
        try:
            yield
        finally:
            active.remove(token)

    client = transport.NativeGuestClient('unused', ROOT, os.getuid(), os.getgid(), local,
                                        limit=pool._operation_timeout(), cadence=0.01, operation=observe)
    client.agent = LocalAgent()
    runtime = {'root': root, 'guest_local': local, 'guest_client': client,
               'submodule_lock': threading.RLock(),
               'env': {'PATH': os.environ['PATH'], 'HOME': str(local), 'LANG': 'C.UTF-8',
                       'GIT_CONFIG_NOSYSTEM': '1', 'GIT_ALLOW_PROTOCOL': 'file'}}
    yield runtime
    assert not active
    assert all(process.poll() == 0 for process in client.agent.children.values())
    assert not list(root.glob('guest-command-*'))
    assert not list(local.glob('native-git-evidence-*'))


def test_failed_production_checkout_reports_original_command_clone_trace_and_both_repositories(
        repositories, native_runtime, monkeypatch, capsys):
    mirror, (missing, advertised) = repositories
    candidate = SimpleNamespace(stage=mirror.parent)
    target = SimpleNamespace(as_dict=lambda: {'fixture': True})
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda _: native_runtime)
    monkeypatch.setattr(pool, '_native_locked_python', lambda *_: Path(sys.executable))
    monkeypatch.setattr(pool, '_coerce_target', lambda value: value)
    with pytest.raises(RuntimeError, match='unable to read tree') as error:
        pool._native_local_metadata(candidate, target, mirror, missing, [], (), task_id='generated-task')
    assert 'exit 128' in str(error.value)
    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith(MARKER)]
    assert len(lines) == 1
    evidence = json.loads(lines[0][len(MARKER):])
    checkout = evidence['source']['checkout']
    assert evidence['argv'] == ['git', '-C', checkout, 'checkout', '--quiet', '--detach', missing]
    assert evidence['returncode'] == 128
    assert evidence['source']['initiating_task'] == 'generated-task'
    assert evidence['source']['mirror'] == str(mirror)
    assert evidence['uid'] == os.geteuid()
    assert evidence['environment']['PATH'].split(os.pathsep)[0] == str(native_runtime['guest_local'] / 'conda/bin')
    assert 'unable to read tree' in evidence['command_output_tail']
    assert '"event":"error"' in evidence['trace2']['text']
    clone = evidence['preceding_clone']
    assert clone['returncode'] == 0
    assert clone['argv'] == ['git', 'clone', '--quiet', '--shared', '--no-checkout', str(mirror), checkout]
    assert advertised in clone['packet_trace']['text']
    assert missing not in clone['packet_trace']['text']
    probes = {row['label']: row for row in evidence['probes']}
    assert probes['mirror commit']['output'].strip() == 'commit'
    assert probes['mirror root tree']['output'].strip() == 'tree'
    assert probes['mirror recursive tree read']['exit'] == 0
    assert probes['checkout commit']['exit'] != 0
    assert probes['checkout root tree']['exit'] != 0
    assert evidence['repositories']['checkout']['files']['shallow']['content']['text'].strip() == advertised
    assert evidence['repositories']['mirror']['files']['shallow']['content']['text']
    assert not evidence.get('capture_error')
    assert git('--git-dir', mirror, 'cat-file', '-t', missing + '^{tree}') == 'tree'


def test_successful_guest_checkout_preserves_output_and_does_not_log(repositories, native_runtime, capsys):
    mirror, (_, advertised) = repositories
    checkout = native_runtime['root'] / 'checkout'
    runtime = {**native_runtime, '_native_source_context': {'mirror': str(mirror),
               'checkout': str(checkout), 'commit': advertised}}
    assert pool._native_run(['git', 'clone', '--quiet', '--shared', '--no-checkout', mirror, checkout], runtime) == b''
    assert runtime['_native_git_clone_evidence']['returncode'] == 0
    assert pool._native_run(['git', '-C', checkout, 'checkout', '--quiet', '--detach', advertised], runtime) == b''
    assert pool._native_run(['git', '-C', checkout, 'rev-parse', 'HEAD'], runtime).strip().decode() == advertised
    assert (checkout / 'fixture.txt').read_text() == 'second'
    assert MARKER not in capsys.readouterr().err


def test_diagnostic_error_does_not_replace_original_failure(repositories, tmp_path, monkeypatch):
    mirror, (missing, _) = repositories
    checkout = tmp_path / 'checkout'
    git('clone', '--quiet', '--shared', '--no-checkout', mirror, checkout)
    records = []
    runtime = {'root': tmp_path, 'env': {**os.environ, 'GIT_ALLOW_PROTOCOL': 'file'},
               '_native_source_context': {'mirror': str(mirror), 'checkout': str(checkout), 'commit': missing},
               '_native_git_failure_sink': lambda value: records.append(json.loads(json.dumps(value)))}
    def broken(*args):
        raise OSError('generated probe failure')
    monkeypatch.setattr(pool, '_native_git_repository_state', broken)
    with pytest.raises(RuntimeError, match='unable to read tree'):
        pool._native_run(['git', '-C', checkout, 'checkout', '--quiet', '--detach', missing], runtime)
    assert len(records) == 2
    assert records[0]['returncode'] == 128
    assert records[-1]['capture_error'] == 'OSError: generated probe failure'
    assert records[-1]['argv'][-1] == missing


def test_trace_size_is_bounded_and_truncation_visible(tmp_path):
    path = tmp_path / 'trace'
    size = pool._NATIVE_GIT_EVIDENCE_BYTES
    path.write_bytes(b'a' * size + b'b' * size)
    value = pool._native_git_trace_file(path)
    assert value == {'bytes': size * 2, 'head': 'a' * (size // 2),
                     'tail': 'b' * (size // 2), 'truncated': True}


def test_host_evidence_reader_rejects_symlink_without_reading_target(tmp_path, capsys):
    private = tmp_path / 'private'; private.write_text('private fixture')
    path = tmp_path / 'git-failure.json'; path.symlink_to(private)
    transport._log_git_failure(path)
    output = capsys.readouterr().err
    assert 'evidence unreadable' in output
    assert 'private fixture' not in output

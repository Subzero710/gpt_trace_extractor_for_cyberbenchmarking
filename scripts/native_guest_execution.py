from __future__ import annotations

import contextlib
import faulthandler
import importlib.util
import json
import os
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def atomic_json(path, value):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.' + path.name + '-', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


class GuestAgent:
    def __init__(self, path, limit, cadence):
        self.path = str(path)
        self.limit = limit
        self.cadence = cadence
        self.lock = threading.RLock()

    def call(self, command, arguments=None, *, deadline=None):
        deadline = time.monotonic() + self.limit if deadline is None else deadline
        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError('metadata guest agent operation exceeded deadline')
            return value
        if not self.lock.acquire(timeout=remaining()):
            raise TimeoutError('metadata guest agent channel is busy')
        try:
            return self._call(command, arguments, remaining)
        finally:
            self.lock.release()

    def _call(self, command, arguments, remaining):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(remaining())
            connection.connect(self.path)
            with connection.makefile('rwb') as wire:
                # QGA may retain a partial response from the previous client.
                # Synchronize the stream before sending a new command.
                token = secrets.randbits(53)
                wire.write(b'\xff' + json.dumps({'execute': 'guest-sync-delimited', 'arguments': {'id': token}}).encode() + b'\n')
                wire.flush()
                while True:
                    connection.settimeout(remaining())
                    line = wire.readline(1048576)
                    if not line:
                        raise TimeoutError('metadata guest agent synchronization failed')
                    if b'\xff' in line:
                        reply = json.loads(line.rsplit(b'\xff', 1)[1])
                        if reply.get('return') == token:
                            break
                request = {'execute': command}
                if arguments is not None:
                    request['arguments'] = arguments
                connection.settimeout(remaining())
                wire.write(json.dumps(request, separators=(',', ':')).encode() + b'\n')
                wire.flush()
                connection.settimeout(remaining())
                raw = wire.readline(1048576)
                if not raw or not raw.endswith(b'\n'):
                    raise RuntimeError('metadata guest agent returned incomplete response')
                response = json.loads(raw)
                if 'return' not in response or 'error' in response:
                    raise RuntimeError('metadata guest agent refused ' + command + ': ' + repr(response))
                return response['return']

    def start(self, argv, *, deadline=None):
        if not argv or not all(isinstance(arg, str) for arg in argv):
            raise ValueError('invalid guest execution command')
        result = self.call('guest-exec', {'path': argv[0], 'arg': argv[1:], 'capture-output': False}, deadline=deadline)
        pid = result.get('pid')
        if type(pid) is not int or pid <= 0:
            raise RuntimeError('metadata guest agent returned invalid process identity')
        return pid

    def status(self, pid, *, deadline=None):
        result = self.call('guest-exec-status', {'pid': pid}, deadline=deadline)
        if type(result.get('exited')) is not bool:
            raise RuntimeError('invalid metadata guest execution status')
        return result

    def run(self, argv):
        deadline = time.monotonic() + self.limit
        pid = self.start(argv, deadline=deadline)
        while True:
            result = self.status(pid, deadline=deadline)
            if result['exited']:
                if result.get('exitcode') != 0:
                    raise RuntimeError('metadata guest administration failed: ' + repr(argv) + ': ' + repr(result))
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('metadata guest administration exceeded elementary deadline')
            time.sleep(min(self.cadence, remaining))


NATIVE_METADATA_EXIT_CODE = 76


class NativeGuestRequired(BaseException):
    def __init__(self, requirements, *, optional=(), detail=None, context=None, header_failures=()):
        super().__init__('target metadata native dependency resolution required')
        self.requirements = requirements
        self.optional = frozenset(optional)
        self.detail = detail
        self.context = context
        self.header_failures = tuple(header_failures)
        if not self.optional <= requirements.keys():
            raise ValueError('optional native lookups lack requirements')


class NativeSourceCompilationRejected(RuntimeError):
    def __init__(self, diagnostic, detail, *, context):
        super().__init__(detail)
        self.diagnostic = diagnostic
        self.context = context


class NativePipTransactionRejected(RuntimeError):
    def __init__(self, detail, *, exit_code, context):
        super().__init__(detail)
        self.exit_code = exit_code
        self.context = context


class NativeGuestClient:
    def __init__(self, socket_path, source, uid, gid, local, *, limit, cadence, operation):
        self.agent = GuestAgent(socket_path, limit, min(cadence, 0.1))
        self.source = Path(source)
        self.uid, self.gid = uid, gid
        self.local = Path(local)
        self.limit, self.cadence = limit, min(cadence, 0.1)
        self.operation = operation
        self.script = self.source / 'scripts/native_guest_execution.py'

    def run(self, argv, runtime, *, timeout=None, interpreter=None, metadata_build=False,
            input=None, install_apt=False, capture_build_requirements=False, conda_abi=False, native_loading=False):
        root = Path(runtime['root'])
        with tempfile.TemporaryDirectory(prefix='guest-command-', dir=root) as temporary:
            job = Path(temporary)
            request = {'schema': 1, 'source': str(self.source), 'argv': [str(arg) for arg in argv],
                       'root': str(root), 'env': runtime['env'], 'interpreter': str(interpreter) if interpreter is not None else None,
                       'timeout': timeout, 'metadata_build': metadata_build, 'install_apt': install_apt,
                       'capture_build_requirements': capture_build_requirements, 'conda_abi': conda_abi,
                       'native_loading': native_loading,
                       'has_input': input is not None, 'build_resolver': callable(runtime.get('_native_build_resolver')),
                       'conda_archive_resolver': callable(runtime.get('_conda_archive_resolver')),
                       'context': runtime.get('_native_source_context'), 'local': str(self.local),
                       'git_clone_evidence': runtime.get('_native_git_clone_evidence')}
            if input is not None:
                (job / 'input').write_bytes(input)
            atomic_json(job / 'request.json', request)
            if conda_abi and (install_apt or metadata_build or capture_build_requirements or interpreter is not None or input is not None):
                raise ValueError('Conda ABI exploration must use its isolated request mode')
            if native_loading and (conda_abi or install_apt or metadata_build or capture_build_requirements
                                   or interpreter is not None or input is not None):
                raise ValueError('native loading exploration requires its isolated request mode')
            executable = str(self.local / 'conda/bin/python') if conda_abi else '/usr/bin/python3'
            command = [executable, '-I', '-B', str(self.script), '--execute', str(job)]
            if not install_apt:
                command = ['/usr/bin/setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups', '--no-new-privs', *command]
            active = {}
            position = 0
            buffered = b''
            last = time.monotonic()
            sequence = 0
            archive_sequence = 0
            pid = None
            reaped = False
            succeeded = False
            result_path = job / 'result.json'
            event_path = job / 'events.jsonl'

            def drain_events():
                nonlocal position, buffered, last
                if not event_path.exists():
                    return
                with event_path.open('rb') as stream:
                    stream.seek(position)
                    data = stream.read()
                    position = stream.tell()
                buffered += data
                while b'\n' in buffered:
                    line, buffered = buffered.split(b'\n', 1)
                    event = json.loads(line)
                    identity = event['operation']
                    if event['event'] == 'begin':
                        if identity in active or not 1 <= event['limit'] <= self.limit:
                            raise RuntimeError('invalid target metadata operation')
                        # The guest owns the elapsed budget of supervised children.
                        # Give the broker its existing cleanup allowance, without
                        # extending the elementary operation or accepting late success.
                        scope = self.operation('guest: ' + event['label'], limit=event['limit'],
                                               supervised=event['supervised'])
                        scope.__enter__()
                        active[identity] = scope
                    elif event['event'] in {'end', 'failed'} and identity in active:
                        scope = active.pop(identity)
                        if event['event'] == 'failed':
                            error = RuntimeError('target metadata operation failed')
                            scope.__exit__(type(error), error, None)
                        else:
                            scope.__exit__(None, None, None)
                    else:
                        raise RuntimeError('unbalanced target metadata operation events')
                    last = time.monotonic()

            try:
                with self.operation('start target metadata command'):
                    pid = self.agent.start(command)
                while True:
                    drain_events()
                    build_request = job / ('build-' + str(sequence) + '.json')
                    if build_request.exists() and not active:
                        resolve = runtime.get('_native_build_resolver')
                        if not callable(resolve):
                            raise RuntimeError('unexpected target build dependency request')
                        payload = json.loads(build_request.read_bytes())
                        paths = resolve(payload)
                        atomic_json(job / ('reply-' + str(sequence) + '.json'), paths)
                        sequence += 1
                        last = time.monotonic()
                    archive_request = job / ('conda-archives-' + str(archive_sequence) + '.json')
                    if archive_request.exists() and not active:
                        resolve_archives = runtime.get('_conda_archive_resolver')
                        if not conda_abi or not callable(resolve_archives):
                            raise RuntimeError('unexpected Conda archive demand')
                        payload = json.loads(archive_request.read_bytes())
                        admitted = resolve_archives(payload)
                        atomic_json(job / ('conda-reply-' + str(archive_sequence) + '.json'), admitted)
                        archive_sequence += 1
                        last = time.monotonic()
                    if result_path.exists() or (not active and time.monotonic() - last >= self.limit):
                        status = self.agent.status(pid)
                        if status['exited']:
                            reaped = True
                            drain_events()
                            if active or buffered or status.get('exitcode') != 0 or not result_path.is_file():
                                raise RuntimeError('target metadata command has incomplete operation evidence: ' + repr(status))
                            result = json.loads(result_path.read_bytes())
                            if result.get('ok') is True:
                                succeeded = True
                                if 'git_clone_evidence' in result:
                                    runtime['_native_git_clone_evidence'] = result['git_clone_evidence']
                                if capture_build_requirements:
                                    return result['build_requirements']
                                return (job / 'stdout').read_bytes()
                            detail = 'target metadata command failed: ' + result['error']
                            if result.get('requirements'):
                                raise NativeGuestRequired(result['requirements'], detail=detail,
                                    context=request['context'], header_failures=result.get('header_failures', ()))
                            if 'compiler_rejection' in result:
                                diagnostic = result['compiler_rejection']
                                if not isinstance(diagnostic, str) or not diagnostic:
                                    raise RuntimeError('invalid target compilation rejection evidence')
                                context = result.get('compiler_context')
                                if context != request['context']:
                                    raise RuntimeError('target compilation rejection belongs to another request')
                                raise NativeSourceCompilationRejected(diagnostic, detail, context=context)
                            if 'native_pip_exit_code' in result:
                                code = result['native_pip_exit_code']
                                context = request['context']
                                if (type(code) is not int or code <= 0 or not isinstance(context, dict)
                                        or context.get('kind') != 'native-loading-transaction'):
                                    raise RuntimeError('invalid native Pip rejection evidence')
                                raise NativePipTransactionRejected(detail, exit_code=code, context=context)
                            raise RuntimeError(detail)
                        if not active and time.monotonic() - last >= self.limit:
                            raise TimeoutError('target metadata orchestration stalled outside an elementary operation')
                    time.sleep(self.cadence)
            finally:
                try:
                    if pid is not None and not reaped:
                        with self.operation('cancel target metadata command'):
                            status = self.agent.status(pid)
                            if not status['exited']:
                                self.agent.run(['/usr/bin/kill', '-TERM', str(pid)])
                                deadline = time.monotonic() + self.limit
                                while not self.agent.status(pid)['exited']:
                                    if time.monotonic() >= deadline:
                                        raise TimeoutError('target metadata command remained active after cancellation')
                                    time.sleep(self.cadence)
                finally:
                    _log_git_failure(job / 'git-failure.json')
                    _log_pip_evidence(job, succeeded=succeeded, request=request)
                    for scope in active.values():
                        error = RuntimeError('target metadata command aborted')
                        scope.__exit__(type(error), error, None)


def _log_pip_evidence(job, *, succeeded, request):
    """Export evidence before the exchange directory is removed, including failures."""
    def read(path, *, ledger=False):
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('unsafe Pip trace file')
            # Bound data crossing the unprivileged guest exchange, just as
            # Git evidence is bounded. An oversized trace is explicitly marked.
            limit = 8 * 1024 * 1024 if ledger else 65536
            if info.st_size > limit:
                print('[pool] diagnostic tail only: ' + str(path.name), file=sys.stderr, flush=True)
                stream.seek(info.st_size - limit)
            raw = stream.read(limit)
        return raw.decode(errors='replace')

    try:
        directories = sorted(job.glob('pip-trace-*'))
        if directories or not succeeded:
            print('[pool] target command evidence: ' + json.dumps({
                'job': job.name, 'context': request['context'], 'argv': request['argv'],
                'succeeded': succeeded}, sort_keys=True), file=sys.stderr, flush=True)
        if not succeeded:
            stack = read(job / 'guest-stack.log')
            if stack:
                print('[pool] guest Python stack:\n' + stack, file=sys.stderr, flush=True)
        files = ('operations.jsonl',) if succeeded else ('operations.jsonl', 'output.log', 'stacks.log', 'timeout.json')
        for directory in directories:
            if directory.is_symlink() or not directory.is_dir():
                raise ValueError('unsafe Pip trace directory')
            for name in files:
                value = read(directory / name, ledger=name == 'operations.jsonl')
                if value:
                    print('[pool] Pip evidence ' + job.name + '/' + directory.name + '/' + name + ':\n'
                          + value, file=sys.stderr, flush=True)
    except (OSError, ValueError) as exc:
        print('[pool] Pip evidence could not be exported: ' + str(exc), file=sys.stderr, flush=True)


def _log_git_failure(path):
    """Retain guest evidence in the broker's durable attempt log before cleanup."""
    try:
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return
        with os.fdopen(descriptor, 'rb') as stream:
            # Bound data crossing the unprivileged guest's exchange directory.
            limit = 8 * 1024 * 1024
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError('invalid Git failure evidence file type/size')
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('Git failure evidence exceeds transfer bound')
            value = json.loads(raw)
        sys.stderr.write('[pool] native Git failure evidence: ' + json.dumps(value, sort_keys=True) + '\n')
        sys.stderr.flush()
    except (OSError, ValueError) as exc:
        print('[pool] native Git failure evidence unreadable: ' + str(exc), file=sys.stderr, flush=True)


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def execute(job):
    job = Path(job)
    request = json.loads((job / 'request.json').read_bytes())
    source = Path(request['source'])
    pool = _load(source / 'scripts/superbench_pool.py', 'native_guest_pool')
    adapter = source / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    local = Path(request['local'])
    events = os.open(job / 'events.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    pool._OPERATION_EVENT_FD = events
    runtime = {'root': Path(request['root']), 'env': request['env'], 'guest_local': local,
               '_native_source_context': request['context'], '_guest_execution': True,
               '_native_git_clone_evidence': request.get('git_clone_evidence'),
               '_native_git_failure_sink': lambda value: atomic_json(job / 'git-failure.json', value),
               '_diagnostic_directory': job}
    sequence = 0
    def resolve(requirements):
        nonlocal sequence
        atomic_json(job / ('build-' + str(sequence) + '.json'), requirements)
        reply = job / ('reply-' + str(sequence) + '.json')
        # Waiting for the host's verified graph producer is orchestration, not
        # an elementary build action. The host owns its finite operations.
        while not reply.exists():
            time.sleep(min(pool._conda_progress_interval(), 0.1))
        result = json.loads(reply.read_bytes())
        sequence += 1
        return result
    if request['build_resolver']:
        runtime['_native_build_resolver'] = resolve
    if request.get('conda_archive_resolver'):
        if not request['conda_abi']:
            raise RuntimeError('Conda archive resolver requires ABI probe mode')
        archive_sequence = 0
        def resolve_archives(packages):
            nonlocal archive_sequence
            atomic_json(job / ('conda-archives-' + str(archive_sequence) + '.json'), packages)
            reply = job / ('conda-reply-' + str(archive_sequence) + '.json')
            while not reply.exists():
                time.sleep(min(pool._conda_progress_interval(), 0.1))
            result = json.loads(reply.read_bytes())
            archive_sequence += 1
            return result
        runtime['_conda_archive_resolver'] = resolve_archives
    result = {'ok': False}
    # This file is on the shared exchange, not in the disposable QCOW2.
    # Sample before the outer watchdog can destroy the VM even if the host
    # worker is killed before it can request guest cancellation. Diagnostic
    # samples never enter the operation or progress channels.
    stack_stream = (job / 'guest-stack.log').open('xb', buffering=0)
    warning = min(pool._operation_timeout(), pool._unregistered_work_timeout()) * 0.8
    faulthandler.dump_traceback_later(warning, repeat=True, file=stack_stream)
    def canceled(_signum, _frame):
        faulthandler.dump_traceback(file=stack_stream, all_threads=True)
        raise InterruptedError('target metadata command canceled')
    signal.signal(signal.SIGTERM, canceled)
    runtime_module = _load(adapter / 'guest_runtime.py', 'native_guest_runtime')
    runtime_module.ROOT = adapter
    runtime_module.CONDA = local / 'conda/bin/conda'
    runtime['_native_diagnostics'] = runtime_module._native_diagnostics
    try:
        if request['install_apt']:
            os_packages = _load(adapter / 'os_packages.py', 'native_guest_os_packages')
            # Reuse the exact guest installer and elementary dpkg supervision.
            os_packages._template_operation = pool._registered_operation
            os_packages.digest = pool.digest
            def install(command, log):
                helper = _load(source / 'infra/workstation/image/apt_downloads.py', 'native_guest_apt')
                offset = command.index('apt-get')
                helper.run_install(command[offset + 1:], launcher=command[:offset],
                    limit=pool._operation_timeout(), cadence=pool._conda_progress_interval(),
                    observe=pool._registered_operation,
                    terminate=lambda p: pool._stop_native_process_group(p, cleanup_limit=pool._operation_timeout(), cadence=pool._conda_progress_interval()),
                    env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}, stdout=log, stderr=subprocess.STDOUT)
            os_packages._install_archives = install
            os_packages.resolve_from_pool(local / 'os-artifacts', Path(request['argv'][0]))
            with pool._registered_operation('inspect target root partition'):
                root_device = subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE', '/'], text=True, timeout=pool._operation_timeout()).strip()
                fstype = subprocess.check_output(['findmnt', '-n', '-o', 'FSTYPE', '/'], text=True, timeout=pool._operation_timeout()).strip()
                parent = subprocess.check_output(['lsblk', '-n', '-o', 'PKNAME', root_device], text=True, timeout=pool._operation_timeout()).strip()
                partition = subprocess.check_output(['lsblk', '-n', '-o', 'PARTN', root_device], text=True, timeout=pool._operation_timeout()).strip()
            if fstype != 'ext4' or not parent or not partition.isdecimal():
                raise RuntimeError('unsupported target root partition layout')
            with pool._registered_operation('grow target root partition'):
                growth = subprocess.run(['growpart', '/dev/' + parent, partition], capture_output=True, text=True, timeout=pool._operation_timeout())
                if growth.returncode and not (growth.returncode == 1 and growth.stdout.startswith('NOCHANGE:')):
                    raise RuntimeError('target partition growth failed: ' + growth.stdout + growth.stderr)
            with pool._registered_operation('grow target root filesystem'):
                subprocess.run(['resize2fs', root_device], check=True, timeout=pool._operation_timeout())
            output = b''
        elif request['conda_abi']:
            if len(request['argv']) != 1:
                raise RuntimeError('invalid Conda ABI exploration request')
            abi = pool._conda_abi_module()
            os.environ.clear()
            os.environ.update(runtime['env'], CONDA_OFFLINE='true', CONDA_NO_PLUGINS='true', CONDA_SOLVER='classic')
            try:
                output = json.dumps(abi.explore_guest(json.loads(Path(request['argv'][0]).read_bytes()),
                                                     runtime_module, pool, runtime), sort_keys=True).encode()
            except abi.MissingNativeLibraries as exc:
                raise pool._native_guest_module().NativeGuestRequired(exc.requirements) from exc
        elif request['native_loading']:
            if len(request['argv']) != 1:
                raise RuntimeError('invalid native loading exploration request')
            value = json.loads(Path(request['argv'][0]).read_bytes())
            if set(value) != {'prefix', 'selected', 'scope', 'budget'}:
                raise RuntimeError('invalid native loading exploration inputs')
            prefix = Path(value['prefix'])
            if (not prefix.is_absolute() or prefix.parent != local / 'envs'
                    or not prefix.is_dir() or prefix.is_symlink()):
                raise RuntimeError('native loading requires a disposable target prefix')
            original_limits = runtime_module.build_limits
            runtime_module.build_limits = lambda env=None: original_limits(runtime['env'] if env is None else env)
            runtime_module._template_operation = pool._registered_operation
            def run(*argv, cwd=None, env=None, input=None, elementary=False):
                with pool._registered_operation('native loading ' + Path(argv[0]).name):
                    return subprocess.run(argv, cwd=cwd, env=runtime['env'] if env is None else env,
                        input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        check=True, timeout=pool._operation_timeout()).stdout
            runtime_module.run = run
            output = json.dumps(runtime_module.certify_native_loading(prefix,
                selected=set(value['selected']), scope=value['scope'], budget=value['budget']),
                sort_keys=True).encode()
        else:
            interpreter = request['interpreter']
            if interpreter is not None and Path(interpreter).is_relative_to(local / 'envs'):
                prefix = Path(interpreter).parent.parent
                activate = local / 'conda/etc/profile.d/conda.sh'
                with pool._registered_operation('activate exact metadata Conda prefix'):
                    raw = subprocess.check_output(['/bin/bash', '-c', 'set -e; source "$1"; conda activate "$2"; env -0', 'activate', str(activate), str(prefix)],
                                                  env=runtime['env'], timeout=pool._operation_timeout())
                runtime['env'] = dict(field.decode().split('=', 1) for field in raw.split(b'\0') if field)
            if interpreter is not None:
                os_tools = _load(adapter / 'os_packages.py', 'native_guest_private_libraries')
                context = request['context']
                scoped_replay = (isinstance(context, dict) and context.get('kind') in
                                 ('native-loading-replay', 'native-loading-transaction'))
                scope = (os_tools.native_scope('environment', context['env_hash']) if scoped_replay
                         else os_tools.native_scope('metadata', str(interpreter)))
                runtime['env'] = os_tools.private_library_environment(scope, runtime['env'],
                    prefix=Path(interpreter).parent.parent)
            if request['capture_build_requirements']:
                scratch = local / 'metadata-scratch'
                scratch.mkdir(exist_ok=True)
                builds = pool._native_metadata_command(request['argv'], runtime, scratch)
                result['build_requirements'] = builds
                output = b''
            else:
                output = pool._native_run(request['argv'], runtime, timeout=request['timeout'], interpreter=interpreter,
                                          metadata_build=request['metadata_build'], input=(job / 'input').read_bytes() if request['has_input'] else None)
        (job / 'stdout').write_bytes(output)
        result['ok'] = True
        if request['argv'][:2] == ['git', 'clone'] and runtime.get('_native_git_clone_evidence') is not None:
            result['git_clone_evidence'] = runtime['_native_git_clone_evidence']
    except BaseException as exc:
        result['error'] = type(exc).__name__ + ': ' + str(exc)
        if isinstance(exc, pool._native_guest_module().NativeGuestRequired):
            result['requirements'] = exc.requirements
        if isinstance(exc, pool._native_guest_module().NativeSourceCompilationRejected):
            result['compiler_rejection'] = exc.diagnostic
            result['compiler_context'] = exc.context
        context = request['context']
        native_replay = isinstance(context, dict) and context.get('kind') == 'native-loading-transaction'
        code = getattr(exc, 'native_pip_returncode', None)
        if native_replay and type(code) is int and code > 0:
            result['native_pip_exit_code'] = code
        if (request['metadata_build'] or native_replay) and request['interpreter'] is not None:
            if getattr(exc, 'header_failures', ()):
                result['header_failures'] = exc.header_failures
            observations = getattr(exc, 'native_observations', None)
            if observations:
                try:
                    with pool._registered_operation('target native lookup diagnostic'):
                        prefix = Path(request['interpreter']).parent.parent
                        os_tools = _load(adapter / 'os_packages.py', 'native_guest_private_libraries')
                        scope = (os_tools.native_scope('environment', context['env_hash']) if native_replay
                                 else os_tools.native_scope('metadata', str(request['interpreter'])))
                        result['requirements'] = runtime_module._native_requests(prefix, observations, scope=scope,
                            interpreter=request['interpreter'], environment=runtime['env'])
                except BaseException as diagnostic:
                    result.pop('native_pip_exit_code', None)
                    result['error'] += '; native diagnostics: ' + str(diagnostic)
    finally:
        faulthandler.cancel_dump_traceback_later()
        stack_stream.close()
        os.close(events)
        atomic_json(job / 'result.json', result)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != '--execute':
        raise SystemExit('metadata guest execution requires a bound job directory')
    execute(sys.argv[2])

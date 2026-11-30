"""Observe Conda's native package groups during offline template provisioning."""
from __future__ import annotations

import concurrent.futures
import functools
import hashlib
import inspect
import itertools
import json
import os
import re
import runpy
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from pathlib import Path, PurePosixPath


def _signature(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode]


def _read_stable(path):
    with open(path, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError('nonregular Conda bytecode input: ' + str(path))
        before = _signature(info)
        data = stream.read()
        if before != _signature(os.fstat(stream.fileno())) or before != _signature(os.stat(path)):
            raise RuntimeError('bytecode input changed while reading: ' + str(path))
    return data, before


def _compiler_identity():
    import importlib.util
    # CPython's compiler lives in the executable and, for shared builds, the
    # mapped libpython. Bind the actual loaded bytes, not just the version tag.
    if sys.implementation.name != 'cpython':
        raise RuntimeError('unsupported Conda bytecode interpreter')
    binaries = {str(Path(sys.executable).resolve(strict=True))}
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and Path(fields[5]).name.startswith('libpython'):
            if not fields[5].startswith('/') or fields[5].endswith(' (deleted)'):
                raise RuntimeError('unverifiable loaded Python library')
            binaries.add(fields[5])
    identity = [sys.version, sys.implementation.name, sys.implementation.cache_tag,
                str(sys.flags), sorted(sys._xoptions.items()), importlib.util.MAGIC_NUMBER.hex(),
                hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                sorted(hashlib.sha256(_read_stable(path)[0]).hexdigest() for path in binaries)]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def _cache_database(directory, limit):
    directory = Path(directory)
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RuntimeError('unsafe Conda bytecode receipt directory')
    path = directory / 'receipts.sqlite'
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid != os.geteuid())):
        raise RuntimeError('unsafe Conda bytecode receipt database')
    db = sqlite3.connect(str(path), timeout=limit, isolation_level=None)
    try:
        db.execute('PRAGMA journal_mode=WAL')
        # Receipts are boot-local hints, not publication or build checkpoints.
        db.execute('PRAGMA synchronous=OFF')
        db.execute('CREATE TABLE IF NOT EXISTS receipts (key TEXT PRIMARY KEY, path TEXT NOT NULL, signature TEXT NOT NULL, sha TEXT NOT NULL)')
    except BaseException:
        db.close()
        raise
    return db


def _compile_one(db, identity, source, target):
    import importlib._bootstrap_external as external
    import importlib.util
    import py_compile
    import struct
    for name in (source, target):
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or path.as_posix() != name:
            raise RuntimeError('noncanonical Conda bytecode path: ' + name)
    if not source.endswith('.py') or importlib.util.cache_from_source(source) != target:
        raise RuntimeError('Conda bytecode target differs from target interpreter: ' + target)
    if os.path.islink(target) or (os.path.lexists(target) and not os.path.isfile(target)):
        raise RuntimeError('unsafe Conda bytecode output: ' + target)
    data, signature = _read_stable(source)
    mode = py_compile._get_default_invalidation_mode()
    if mode == py_compile.PycInvalidationMode.TIMESTAMP:
        header = importlib.util.MAGIC_NUMBER + struct.pack('<III', 0, int(signature[3] / 10**9) & 0xffffffff, len(data) & 0xffffffff)
    elif mode == py_compile.PycInvalidationMode.CHECKED_HASH:
        header = importlib.util.MAGIC_NUMBER + struct.pack('<I', 3) + importlib.util.source_hash(data)
    else:
        raise RuntimeError('unsupported native bytecode invalidation mode')
    key = hashlib.sha256(json.dumps([identity, source, target, hashlib.sha256(data).hexdigest(), mode.name]).encode()).hexdigest()
    receipt = db.execute('SELECT path, signature, sha FROM receipts WHERE key=?', (key,)).fetchone()
    bytecode = None
    if receipt is not None:
        donor, recorded, sha = receipt
        try:
            info = os.lstat(donor)
        except FileNotFoundError:
            info = None
        # A removed or changed environment is not an admissible cache entry.
        if info is not None and stat.S_ISREG(info.st_mode) and _signature(info) == json.loads(recorded):
            original, actual = _read_stable(donor)
            if actual != json.loads(recorded) or hashlib.sha256(original).hexdigest() != sha or original[:8] != header[:8]:
                raise RuntimeError('verified Conda bytecode receipt differs: ' + donor)
            bytecode = header + original[16:]
        else:
            db.execute('DELETE FROM receipts WHERE key=? AND path=? AND signature=?', (key, donor, recorded))
    reused = bytecode is not None
    if not reused:
        try:
            code = compile(data, source, 'exec', dont_inherit=True, optimize=-1)
        except (SyntaxError, UnicodeError, ValueError) as exc:
            # Native Conda compileall reports source-language errors but retains
            # the package. Do not turn an intentionally non-importable file into
            # a failed environment transaction.
            print('Conda bytecode source error: ' + repr(exc), file=sys.stderr)
            return 'source-error'
        if mode == py_compile.PycInvalidationMode.TIMESTAMP:
            bytecode = external._code_to_timestamp_pyc(code, int(signature[3] / 10**9), len(data))
        else:
            bytecode = external._code_to_hash_pyc(code, importlib.util.source_hash(data), True)
    if _signature(os.stat(source)) != signature:
        raise RuntimeError('Conda bytecode source changed before publication: ' + source)
    # Retain native py_compile's atomic write and source-derived mode. A hit
    # in another prefix never shares a mutable inode with that environment.
    Path(target).parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(target) or (os.path.lexists(target) and not os.path.isfile(target)):
        raise RuntimeError('Conda bytecode output changed type: ' + target)
    if not (reused and os.path.abspath(target) == receipt[0] and bytes(bytecode) == original):
        external._write_atomic(target, bytecode, external._calc_mode(source))
    if not reused:
        db.execute('INSERT OR REPLACE INTO receipts VALUES (?, ?, ?, ?)',
                   (key, os.path.abspath(target), json.dumps(_signature(os.stat(target))), hashlib.sha256(bytecode).hexdigest()))
    return 'reused' if reused else 'compiled'


def _worker_main(directory, limit):
    identity = _compiler_identity()
    db = _cache_database(directory, limit)
    try:
        print(json.dumps({'ready': identity}), flush=True)
        for line in sys.stdin:
            source, target = json.loads(line)
            result = _compile_one(db, identity, source, target)
            print(json.dumps({'result': result}), flush=True)
    finally:
        db.close()


def _io_full_total():
    rows = [line for line in Path('/proc/pressure/io').read_text().splitlines() if line.startswith('full ')]
    if len(rows) != 1:
        raise RuntimeError('missing unique guest I/O pressure counter')
    return int(dict(field.split('=', 1) for field in rows[0].split()[1:])['total'])


def _next_parallelism(current, maximum, elapsed_us, stalled_us):
    if elapsed_us <= 0 or stalled_us < 0:
        raise RuntimeError('invalid guest I/O pressure interval')
    # Reduce concurrency when globally stalled time exceeds productive time;
    # probe one more worker when productive time exceeds stalled time.
    if stalled_us > elapsed_us - stalled_us:
        return max(1, current - 1)
    if stalled_us < elapsed_us - stalled_us:
        return min(maximum, current + 1)
    return current


def _compile_controls():
    settings = json.loads(Path(__file__).with_name('guest-contract.json').read_bytes())
    limit = int(os.environ['GPTTRACE_TEMPLATE_TIMEOUT'])
    cadence, cleanup = settings['progress_interval_seconds'], settings['cleanup_timeout_seconds']
    if not (type(cadence) is type(cleanup) is int and 1 <= cadence <= limit <= 180 and 1 <= cleanup <= limit):
        raise RuntimeError('invalid Conda compile supervision controls')
    return limit, cadence, cleanup


def _compile_pool(python, prefix, jobs, emit, events, *, controls=None, directory=None, on_submit=None):
    limit, cadence, cleanup = _compile_controls() if controls is None else controls
    directory = Path('/run') / (Path(__file__).stem + '-bytecode-receipts') if directory is None else Path(directory)
    maximum = min(len(os.sched_getaffinity(0)), len(jobs))
    if not maximum:
        return Counter()
    db = _cache_database(directory, limit)
    db.close()
    local = threading.local()
    lock = threading.Lock()
    workers, stopped = [], threading.Event()
    counts = Counter()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=maximum)

    def work(package, source, target):
        ident = next(events)
        label = 'conda:compile:' + package + ':' + source
        emit('begin', ident, label)
        try:
            if not hasattr(local, 'process'):
                with lock:
                    if stopped.is_set():
                        raise RuntimeError('Conda compile pool stopped')
                    process = subprocess.Popen([str(python), '-B', '-Wi', '-u', str(Path(__file__).resolve()),
                                                '--compile-worker', str(directory), str(limit)], cwd=prefix,
                                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                    workers.append(process)
                ready = json.loads(process.stdout.readline())
                if set(ready) != {'ready'} or not re.fullmatch(r'[a-f0-9]{64}', ready['ready']):
                    raise RuntimeError('invalid target compiler identity')
                local.process = process
            process = local.process
            process.stdin.write(json.dumps([source, target]) + '\n')
            process.stdin.flush()
            result = json.loads(process.stdout.readline())
            if set(result) != {'result'} or result['result'] not in {'compiled', 'reused', 'source-error'}:
                raise RuntimeError('invalid target compiler response')
            return result['result']
        finally:
            emit('end', ident, label)

    pending = deque(jobs)
    active = {}
    capacity = 1
    peak_active = 0
    started = time.monotonic()
    now = started
    last, pressure = now, _io_full_total()
    successful = False
    try:
        while pending or active:
            while pending and len(active) < capacity:
                job = pending.popleft()
                if on_submit is not None:
                    on_submit(job)
                active[executor.submit(work, *job)] = (time.monotonic() + limit, job)
            peak_active = max(peak_active, len(active))
            now = time.monotonic()
            deadline, job = min(active.values())
            if now >= deadline:
                raise TimeoutError('Conda bytecode operation exceeded deadline: ' + job[1])
            done, _ = concurrent.futures.wait(active, timeout=max(0, min(deadline, last + cadence) - now),
                                                return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                deadline, job = active.pop(future)
                if time.monotonic() >= deadline:
                    raise TimeoutError('Conda bytecode operation exceeded deadline: ' + job[1])
                counts[future.result()] += 1
            now = time.monotonic()
            if now - last >= cadence:
                current = _io_full_total()
                capacity = _next_parallelism(capacity, maximum, (now - last) * 10**6, current - pressure)
                last, pressure = now, current
        successful = True
    finally:
        stopped.set()
        with lock:
            if not successful:
                for process in workers:
                    if process.poll() is None:
                        process.kill()
        executor.shutdown(wait=True, cancel_futures=True)
        deadline = time.monotonic() + cleanup
        errors = []
        for process in workers:
            try:
                process.stdin.close()
            except BrokenPipeError as exc:
                if successful:
                    errors.append(exc)
        for process in workers:
            try:
                status = process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                if process.poll() is None:
                    process.kill()
                errors.append(exc)
            else:
                if successful and status:
                    errors.append(RuntimeError('target compiler exited with status ' + str(status)))
        for process in workers:
            try:
                process.wait(timeout=cleanup)
            except subprocess.TimeoutExpired as exc:
                errors.append(exc)
            finally:
                process.stdout.close()
        if errors:
            raise RuntimeError('Conda compile pool cleanup failed: ' + '; '.join(map(str, errors)))
    print('Conda bytecode workers: ' + json.dumps({'started': len(workers), 'peak_active': peak_active,
          'seconds': round(time.monotonic() - started, 3)}, sort_keys=True), file=sys.stderr)
    return counts


def instrument_bytecode_actions(link, path_actions, emit, events, observe, **pool_options):
    def package_label(stage, package):
        return stage + ':' + package.name

    aggregate = link.AggregateCompileMultiPycAction
    initialize = aggregate.__init__
    compile_type = path_actions.CompileMultiPycAction

    @functools.wraps(initialize)
    def initialize_compile(self, *individuals, **kwargs):
        initialize(self, *individuals, **kwargs)
        sources, targets, jobs, owners = {}, {}, [], {}
        for action in individuals:
            if (type(action) is not compile_type or action.target_prefix != self.target_prefix
                    or action.transaction_context['target_python_version'] != self.transaction_context['target_python_version']):
                raise RuntimeError('incompatible Conda compile action in aggregate')
            for source, target in zip(action.source_short_paths, action.target_short_paths, strict=True):
                if source in sources or target in targets:
                    if sources.get(source) != target or targets.get(target) != source:
                        raise RuntimeError('ambiguous Conda bytecode path ownership')
                    continue
                sources[source], targets[target] = target, source
                jobs.append((action.package_info.name, source, target))
                owners[source] = action
        if set(sources) != set(self.source_short_paths) or set(targets) != set(self.target_short_paths):
            raise RuntimeError('Conda compile partition differs from native aggregate')
        self._gpttrace_jobs = tuple(jobs)
        self._gpttrace_individuals = individuals
        self._gpttrace_owners = owners

    def execute_aggregate(self):
        python = Path(self.target_prefix) / path_actions.get_python_short_path(self.transaction_context['target_python_version'])
        def admit(job):
            self._gpttrace_owners[job[1]]._execute_successful = True
        counts = _compile_pool(python, self.target_prefix, self._gpttrace_jobs, emit, events, on_submit=admit, **pool_options)
        print('Conda bytecode pool: ' + json.dumps(counts, sort_keys=True), file=sys.stderr)
        self._execute_successful = True

    reverse_package = observe(compile_type.reverse,
                              lambda action: package_label('reverse:compile', action.package_info))

    def reverse_aggregate(self):
        for action in reversed(self._gpttrace_individuals):
            if action._execute_successful:
                reverse_package(action)
                action._execute_successful = False
        self._execute_successful = False

    aggregate.__init__ = initialize_compile
    aggregate.execute = execute_aggregate
    aggregate.reverse = reverse_aggregate


def instrument_package_actions(link, cache, path_actions, emit):
    transaction = link.UnlinkLinkTransaction
    events = itertools.count(1)

    def observe(function, describe):
        @functools.wraps(function)
        def observed(*args, **kwargs):
            identity = next(events)
            label = 'conda:' + describe(*args, **kwargs)
            emit('begin', identity, label)
            try:
                return function(*args, **kwargs)
            finally:
                emit('end', identity, label)
        return observed

    def package_label(stage, package):
        return stage + ':' + package.name

    def group_label(stage, group):
        phase = stage + ':' + group.type
        if group.pkg_data is None:
            return phase + ':transaction'
        return package_label(phase, group.pkg_data)

    def static_method(cls, name, describe):
        descriptor = vars(cls)[name]
        if not isinstance(descriptor, staticmethod):
            raise RuntimeError('unexpected Conda static method: ' + name)
        setattr(cls, name, staticmethod(observe(descriptor.__func__, describe)))

    def module_function(module, name, describe):
        setattr(module, name, observe(getattr(module, name), describe))

    # Conda flattens every package into one verification loop. Call the
    # original verifier on each native group, retaining order and all errors.
    descriptor = vars(transaction)['_verify_individual_level']
    if not isinstance(descriptor, staticmethod):
        raise RuntimeError('unexpected Conda package verifier')
    verify = descriptor.__func__
    verify_group = observe(verify, lambda groups: group_label('verify', groups[0][0]))

    @functools.wraps(verify)
    def verify_packages(prefix_action_group):
        errors = []
        for groups in prefix_action_group:
            for group in groups:
                if group.type == 'record':
                    # The native record group contains one action per package.
                    for action in group.actions:
                        package = group._replace(pkg_data=action.package_info, actions=(action,))
                        errors.extend(verify_group(((package,),)))
                else:
                    errors.extend(verify_group(((group,),)))
        return errors

    transaction._verify_individual_level = staticmethod(verify_packages)

    instrument_bytecode_actions(link, path_actions, emit, events, observe)

    # Link/unlink/entry-point/menu and rollback groups keep their original
    # action order, exception handling and rollback semantics. Record creation
    # is the one multi-package group with individual native package actions.
    for name, phase in (('_execute_actions', 'execute'), ('_reverse_actions', 'reverse')):
        descriptor = vars(transaction)[name]
        if not isinstance(descriptor, staticmethod):
            raise RuntimeError('unexpected Conda group method: ' + name)
        original = descriptor.__func__
        grouped = observe(original, lambda group, *args, phase=phase, **kwargs: group_label(phase, group))

        def dispatch(group, *args, original=original, grouped=grouped, **kwargs):
            if group.type == 'record' or (group.type == 'compile' and group.pkg_data is None):
                return original(group, *args, **kwargs)
            return grouped(group, *args, **kwargs)

        setattr(transaction, name, staticmethod(functools.wraps(original)(dispatch)))

    for name in ('execute', 'reverse'):
        cls = path_actions.CreatePrefixRecordAction
        original = vars(cls)[name]
        setattr(cls, name, observe(original, lambda action, name=name: package_label(name + ':record', action.package_info)))

    # Package creation and native scripts are also independently bounded.
    for name in ('_make_link_actions', '_make_entry_point_actions', '_make_compile_actions'):
        static_method(transaction, name, lambda context, package_info, *args, name=name, **kwargs: package_label(name, package_info))
    module_function(link, 'make_unlink_actions', lambda context, prefix, prefix_record: package_label('prepare-unlink', prefix_record))
    module_function(link, 'read_package_info', lambda record, cache_record: package_label('read-package-info', record))
    module_function(link, 'run_script', lambda prefix, prec, action='post-link', *args, **kwargs: package_label('script:' + action, prec))
    static_method(transaction, '_verify_prefix_level', lambda argument: 'verify-prefix')

    static_method(cache.ProgressiveFetchExtract, 'make_actions_for_record',
                  lambda record: package_label('prepare-package', record))
    for name in ('do_cache_action', 'do_extract_action'):
        module_function(cache, name, lambda prec, *args, name=name, **kwargs: package_label(name, prec))
    for name in ('do_cleanup', 'do_reverse'):
        module_function(cache, name, lambda actions, name=name: name + ':package-cache')


def run_native_conda_actions(arguments, emit, *, controls, directory):
    events = itertools.count(1)
    thread_scope = threading.local()
    from conda.core import link, package_cache_data, path_actions

    def observe(function, describe):
        @functools.wraps(function)
        def observed(*args, **kwargs):
            ident = next(events)
            description = 'conda:' + describe(*args, **kwargs)
            if args:
                subject = args[0]
                attributes = vars(subject) if hasattr(subject, '__dict__') else {}
                detail = attributes.get('target_short_path')
                if detail is None:
                    detail = attributes.get('source_short_path')
                if detail is not None:
                    description += ':' + str(detail)[:200]
            stack = getattr(thread_scope, 'stack', None)
            if stack is None:
                stack = []
                thread_scope.stack = stack
            if stack:
                emit('pause', stack[-1][0], stack[-1][1])
            emit('begin', ident, description)
            stack.append((ident, description))
            try:
                return function(*args, **kwargs)
            finally:
                stack.pop()
                emit('end', ident, description)
                if stack:
                    emit('resume', stack[-1][0], stack[-1][1])
        return observed

    def wrap(function, label):
        return observe(function, lambda *_args, **_kwargs: label)

    def descendants(parent):
        for subtype in parent.__subclasses__():
            yield subtype
            yield from descendants(subtype)

    classes = list(dict.fromkeys((path_actions._Action, *descendants(path_actions._Action))))
    instrumented = 0
    for cls in classes:
        for name in ('execute', 'verify'):
            function = cls.__dict__.get(name)
            if inspect.isfunction(function) and not getattr(function, '__isabstractmethod__', False):
                setattr(cls, name, wrap(function, cls.__name__ + '.' + name))
                instrumented += 1
    if instrumented < 2:
        raise RuntimeError('Conda elementary action instrumentation is unavailable')

    instrument_bytecode_actions(link, path_actions, emit, events, observe,
                                controls=controls, directory=directory)

    # Each explicit archive gets its own preparation budget. This is not the
    # deadline for ProgressiveFetchExtract.execute, which handles many archives.
    original_record = package_cache_data.ProgressiveFetchExtract.make_actions_for_record
    package_cache_data.ProgressiveFetchExtract.make_actions_for_record = staticmethod(
        wrap(original_record, 'prepare_package'))
    link.run_script = wrap(link.run_script, 'package_script')
    package_cache_data.do_extract_action = wrap(
        package_cache_data.do_extract_action, 'extract_package')
    package_cache_data.do_cache_action = wrap(
        package_cache_data.do_cache_action, 'cache_package')
    emit('ready', 0, 'conda:instrumented')
    sys.argv = ['conda', *arguments]
    try:
        runpy.run_module('conda', run_name='__main__', alter_sys=True)
    except SystemExit as exc:
        if exc.code is None or exc.code == 0:
            emit('complete', 0, 'conda:complete')
        raise
    else:
        emit('complete', 0, 'conda:complete')


def main():
    arguments = sys.argv[1:]
    if not ((arguments[:1] == ['create'] and ('--offline' in arguments or '--clone' in arguments))
            or arguments[:2] == ['env', 'remove']):
        raise ValueError('unsupported supervised Conda template operation')
    from conda.core import link, package_cache_data, path_actions

    with Path('/dev/ttyS0').open('wb', buffering=0) as serial:
        writer = threading.Lock()

        def emit(event, identity, description):
            label = f'conda-{identity}-' + re.sub(r'[^a-zA-Z0-9._+-]', '-', description)
            payload = f'GPTTRACE_TEMPLATE {event} {label[:128]}\n'.encode('ascii')
            with writer:
                if serial.write(payload) != len(payload):
                    raise OSError('short Conda serial record')

        instrument_package_actions(link, package_cache_data, path_actions, emit)
        sys.argv = ['conda', *arguments]
        runpy.run_module('conda', run_name='__main__', alter_sys=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--compile-worker']:
        _worker_main(sys.argv[2], int(sys.argv[3]))
    else:
        main()

#!/usr/bin/env python3
"""SWE-Gym Lite acquisition; the host resolves and downloads immutable inputs.

The privileged broker owns publication and an offline target metadata VM.
Package backends execute in that VM, not in the host acquisition process.
"""
from __future__ import annotations
import argparse
import ast
import importlib.util
import concurrent.futures
import contextlib
import contextvars
import functools
import heapq
import base64
import gzip
import configparser
import hashlib
import io
import itertools
import json
import os
import re
import select
import shlex
import signal
import shutil
import stat
import tempfile
import threading
import subprocess
import sys
import time
import tomllib
import urllib.parse
import urllib.request
import http.client
import socket
import ssl
import tarfile
import zipfile
import urllib.error
import weakref
from collections import defaultdict
from pathlib import Path

def _load_locked_python_minors():
    """Derive supported target minors from the committed Conda lock."""
    lock_path = Path(__file__).resolve().parents[1] / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/conda-lock.json'
    try:
        payload = json.loads(lock_path.read_bytes())
        rows = payload.get('artifacts', {}).values()
        minors = sorted({'.'.join(str(row['version']).split('.')[:2]) for row in rows
                         if row.get('name') == 'python' and re.fullmatch(r'\d+\.\d+\.\d+', str(row.get('version', '')))})
    except (OSError, ValueError, KeyError, TypeError):
        minors = []
    if not minors:
        raise RuntimeError('the pinned Conda lock does not define target Python identities')
    return tuple(minors)


PYTHONS = _load_locked_python_minors()
REPO = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
COMMIT = re.compile(r'[a-f0-9]{40}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
KALI_SIGNING_FPR = '827C8569F2518CC677FECA1AED65462EC8D5E4C5'
MAX_SOURCE = 12 * 1024 * 1024
MAX_VCS_CLOSURE = 256
def _golden_dependency():
    path = Path(__file__).resolve().parents[1] / 'golden-dependency.json'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('sealed Kali dependency identity is required for target dependency resolution')
    try:
        value = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise RuntimeError('sealed Kali dependency identity is invalid') from exc
    target = value.get('target_environment') if isinstance(value, dict) else None
    if (not isinstance(value, dict)
            or set(value) != {'schema', 'target_environment', 'npm_version', 'apt_package_manifest_sha256'}
            or not isinstance(value.get('apt_package_manifest_sha256'), str)
            or SHA.fullmatch(value['apt_package_manifest_sha256']) is None
            or value.get('schema') != 1 or not isinstance(target, dict)):
        raise RuntimeError('sealed Kali dependency identity is invalid')
    return value


def _golden_system_python():
    target = _golden_dependency()['target_environment']
    markers = target.get('markers') if isinstance(target, dict) else None
    value = markers.get('python_full_version') if isinstance(markers, dict) else None
    if not isinstance(value, str) or not re.fullmatch(r'\d+\.\d+\.\d+', value):
        raise RuntimeError('verified Kali dependency identity lacks the full system Python identity')
    return value


def _pinned_npm_version():
    value = _golden_dependency().get('npm_version')
    if not isinstance(value, str) or not re.fullmatch(r'v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?', value):
        raise RuntimeError('verified Kali dependency identity lacks the pinned npm tool identity')
    return value
DOWNLOAD_RETRY_HTTP = frozenset({408, 425, 429, 500, 502, 503, 504})
# GPT_TRACE_SWEGYM_GLOBAL_ARTIFACT_POOL_V1
PIP_ARTIFACT_MODEL = 'global-content-addressed-pip-v2-target-provenance'


_OPERATION_EVENT_FD = None
_OPERATION_IDS = itertools.count(1)
_OPERATION_ACTORS = weakref.WeakKeyDictionary()
_OPERATION_ACTORS_LOCK = threading.Lock()


class _OperationActor:
    def __init__(self):
        self.changed = time.monotonic()
        self.active = {}


def _actor(thread, *, register=False):
    with _OPERATION_ACTORS_LOCK:
        actor = _OPERATION_ACTORS.get(thread)
        if actor is None and register:
            actor = _OperationActor()
            _OPERATION_ACTORS[thread] = actor
        return actor


def _operation_event(event):
    descriptor = _OPERATION_EVENT_FD
    data = json.dumps(event, separators=(',', ':')).encode('ascii') + b'\n'
    if len(data) > os.fpathconf(descriptor, 'PC_PIPE_BUF'):
        raise RuntimeError('acquisition operation event exceeds atomic pipe capacity')
    deadline = time.monotonic() + _operation_timeout()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('acquisition supervisor event channel stopped accepting records')
        _, ready, _ = select.select([], [descriptor], [], remaining)
        if ready:
            try:
                if os.write(descriptor, data) != len(data):
                    raise RuntimeError('partial acquisition operation event')
            except BlockingIOError:
                continue
            return


@contextlib.contextmanager
def _registered_operation(label, *, limit=None, process=None, started=None, supervised=False):
    report = _OPERATION_EVENT_FD is not None
    actor = _actor(threading.current_thread(), register=report)
    if actor is None:
        yield
        return
    operation = next(_OPERATION_IDS)
    tid = threading.get_native_id()
    limit = _operation_timeout() if limit is None else limit
    started = time.monotonic() if started is None else started
    with _OPERATION_ACTORS_LOCK:
        actor.active[operation] = started + limit
    try:
        if report:
            _operation_event({'event': 'begin', 'operation': operation, 'thread': tid,
                              'label': label, 'started': started, 'limit': limit,
                              'process': process, 'supervised': supervised})
        try:
            yield
        except BaseException:
            if report:
                _operation_event({'event': 'failed', 'operation': operation, 'thread': tid,
                                  'finished': time.monotonic()})
            raise
        else:
            if report:
                _operation_event({'event': 'end', 'operation': operation, 'thread': tid,
                                  'finished': time.monotonic()})
    finally:
        with _OPERATION_ACTORS_LOCK:
            del actor.active[operation]
            actor.changed = time.monotonic()


def _supervised_operation(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        with _registered_operation(function.__name__):
            return function(*args, **kwargs)
    return run


@_supervised_operation
def digest(path):
    path = Path(path)
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise RuntimeError('unsafe or changed SHA-256 input')
        h = hashlib.sha256()
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            for chunk in iter(lambda: stream.read(1048576), b''): h.update(chunk)
        after = os.fstat(fd)
        if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise RuntimeError('file changed during SHA-256 verification')
        return h.hexdigest()
    finally:
        os.close(fd)


# A single progress owner prevents background workers and command logs from
# competing for the same terminal. All counters describe completed, observed
# work; we intentionally do not claim a global time/work percentage.
_POOL_PROGRESS = None


class _PoolProgress:
    """Compact real-work progress for interactive and durable non-TTY logs.

    TTY output is redrawn in place. A broker-owned append-only log receives
    only stage changes, meaningful count milestones and material byte progress.
    No timer generates an unchanged log record.
    """
    def __init__(self, stream=None, *, tty=None, interval=None, progress_path=None, operation_id=None, rx_counter=None):
        if (progress_path is None) != (operation_id is None):
            raise ValueError("progress snapshot requires both its path and operation identity")
        self.progress_path = None if progress_path is None else Path(progress_path)
        self.operation_id = operation_id
        self.last_snapshot = 0.0
        self.last_snapshot_value = None
        self.stream = sys.stdout if stream is None else stream
        self.tty = self.stream.isatty() if tty is None else tty
        self.interval = _conda_progress_interval() if interval is None else interval
        self.lock = threading.RLock()
        self.stage = 'Preparation'
        self.completed = None
        self.total = None
        self.unit = ''
        self.details = ''
        self.network_bytes = 0
        self.transfers = {}
        self.pip_bytes = 0
        self.pip_active = 0
        self._pip_transfer_active = 0
        self._pip_closure_active = 0
        self.phase_artifacts = {}
        self.phase_byte_stage = None
        self.phase_current = self.phase_total = 0
        self.phase_unknown = set()
        self.artifact_volume = {}
        self.volume_closed = False
        self.phase_aliases = {}
        self.stage_epoch = 0
        self.rx_counter = rx_counter
        self.last_time = time.monotonic()
        self.last_bytes = 0
        self.speed = 0.0
        self.last_emit = 0.0
        self.last_stage = None
        self.last_count_bucket = None
        self.last_report_bytes = 0
        self.last_output = ''

    def _volume_record(self, sha, size, acquired):
        if not SHA.fullmatch(sha) or not 0 <= acquired <= size:
            raise RuntimeError('invalid global artifact volume')
        previous = self.artifact_volume.get(sha)
        if previous is not None and previous[1] != size:
            raise RuntimeError('conflicting size for identical SHA-256 artifact')
        self.artifact_volume[sha] = [acquired, size]

    def _volume(self):
        return {'identified_bytes': sum(row[1] for row in self.artifact_volume.values()),
                'acquired_bytes': sum(row[0] for row in self.artifact_volume.values()),
                'artifacts': len(self.artifact_volume), 'complete': self.volume_closed}

    def close_volume(self, links):
        with self.lock:
            # Only the actually referenced, verified CAS constitutes the final total.
            self.artifact_volume = {sha: [row['size'], row['size']] for sha, row in links.items()}
            self.volume_closed = True
            self._emit(force=True)

    @staticmethod
    def _count_bucket(completed, total):
        if completed is None or total is None or total == 0:
            return None
        # At most ten non-TTY records per known set, irrespective of its size.
        return min(10, completed * 10 // total)

    def begin_artifact_phase(self, stage, artifacts, *, aliases=None, sha256=True):
        with self.lock:
            if self.stage == stage:
                self.stage_epoch += 1
            self.phase_aliases = {} if aliases is None else dict(aliases)
            if sha256:
                for sha, row in artifacts.items():
                    if row['size'] is not None:
                        self._volume_record(sha, row['size'], row['size'] if row['cached'] else row['retained_bytes'])
            self.phase_byte_stage = stage
            self.phase_artifacts = {sha: [row['retained_bytes'], row['size']]
                                    for sha, row in artifacts.items() if not row['cached']}
            self.phase_current = sum(row[0] for row in self.phase_artifacts.values())
            self.phase_total = sum(row[1] for row in self.phase_artifacts.values() if row[1] is not None)
            self.phase_unknown = {key for key,row in self.phase_artifacts.items() if row[1] is None}
            self.update(stage, 0, len(artifacts), 'archives', force=True)

    def phase_counts(self):
        if self.stage == self.phase_byte_stage and not self.phase_unknown:
            return self.phase_current, self.phase_total, 'bytes'
        return self.completed, self.total, self.unit

    def _phase_size(self, key, size):
        row=self.phase_artifacts[key]
        if row[1] is None:
            self.phase_unknown.remove(key)
            self.phase_total += size
            row[1]=size
        elif row[1]!=size:
            raise RuntimeError('archive size differs from planned phase artifact')

    def _phase_details(self):
        if self.stage == self.phase_byte_stage and self.phase_unknown:
            known_acquired=sum(row[0] for row in self.phase_artifacts.values() if row[1] is not None)
            return f'{known_acquired/1024**3:.3f}/{self.phase_total/1024**3:.3f} GiB identifiés | {len(self.phase_unknown)} tailles à découvrir'
        return self.details

    def _render(self):
        message = '[pool] ' + self.stage
        current, total, unit = self.phase_counts()
        if unit == 'bytes':
            percent = 100 * current / total if total else 100.0
            message += ' %.3f/%.3f GiB (%.1f%% de la phase)' % (
                current / 1024 ** 3, total / 1024 ** 3, percent)
        elif current is not None and total is not None:
            message += ' %s/%s %s' % (current, total, unit)
        elif current is not None:
            message += ' %s %s' % (current, unit)
        if self._phase_details():
            message += ' | ' + self._phase_details()
        observed = self.network_bytes + self.pip_bytes
        if observed or self.transfers or self.pip_active:
            message += ' | %.1f MiB reçus | %.2f MiB/s' % (
                observed / 1048576, self.speed / 1048576)
        if self.pip_active:
            message += ' | %s pip actifs' % self.pip_active
        return message

    def _publish_snapshot(self, now, *, force=False):
        """Atomic, durable stage counters for broker polling. No estimates."""
        if self.progress_path is None:
            return
        current, total, unit = self.phase_counts()
        if (current is not None and (type(current) is not int or current < 0)
                or total is not None and (type(total) is not int or total < 0)
                or current is not None and total is not None and current > total):
            raise RuntimeError('invalid verified progress counters')
        payload = {
            'schema': 2, 'operation_id': self.operation_id,
            'stage': self.stage, 'completed': current, 'total': total,
            'unit': unit, 'network_bytes': self.network_bytes,
            'pip_bytes': self.pip_bytes, 'pip_active': self.pip_active,
            'details': self._phase_details(), 'stage_epoch': self.stage_epoch,
            'volume': self._volume(),
            'rx_bytes': self.rx_counter() if self.rx_counter is not None else self.network_bytes+self.pip_bytes,
        }
        value = json.dumps(payload, sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False).encode('utf-8') + b'\n'
        if len(value) > 8192:
            raise RuntimeError('verified progress snapshot exceeds fixed protocol bound')
        # Publish every observed stage/count transition immediately; sample raw
        # byte changes no more often than the configured reporting interval.
        prior = self.last_snapshot_value
        semantic = (payload['stage'], self.stage_epoch, current if unit != 'bytes' else None, total, unit, payload['pip_active'], payload['details'] if unit!='bytes' and not self.phase_unknown else '')
        old_semantic = None if prior is None else (
            prior['stage'], prior['stage_epoch'], prior['completed'] if prior['unit'] != 'bytes' else None,
            prior['total'], prior['unit'], prior['pip_active'], prior['details'] if prior['unit']!='bytes' and not self.phase_unknown else '')
        if not (force or prior is None or semantic != old_semantic
                or now - self.last_snapshot >= self.interval):
            return
        if payload == prior:
            return
        path = self.progress_path
        if path.parent.is_symlink() or not path.parent.is_dir():
            raise RuntimeError('untrusted verified progress directory')
        descriptor, temporary = tempfile.mkstemp(prefix='.fetch-progress-', dir=path.parent)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            self.last_snapshot = now
            self.last_snapshot_value = payload
        finally:
            Path(temporary).unlink(missing_ok=True)

    def _emit(self, *, force=False, changed_stage=False):
        now = time.monotonic()
        total_bytes = self.network_bytes + self.pip_bytes
        elapsed = now - self.last_time
        if elapsed >= self.interval or force:
            self.speed = max(0, total_bytes - self.last_bytes) / max(elapsed, 1e-6)
            self.last_bytes = total_bytes
            self.last_time = now
        rendered = self._render()
        if self.tty:
            if not force and now - self.last_emit < 0.2:
                self._publish_snapshot(now, force=changed_stage)
                return
            self.stream.write('\r\x1b[K' + rendered)
            if force:
                self.stream.write('\n')
            self.stream.flush()
        else:
            current, total, _unit = self.phase_counts()
            bucket = self._count_bucket(current, total)
            material_bytes = (total_bytes - self.last_report_bytes >= 64 * 1048576
                              and now - self.last_emit >= self.interval)
            milestone = (bucket is not None and bucket != self.last_count_bucket)
            if not (force or changed_stage or milestone or material_bytes):
                self._publish_snapshot(now)
                return
            if rendered != self.last_output:
                self.stream.write(rendered + '\n')
                self.stream.flush()
                self.last_output = rendered
            self.last_count_bucket = bucket
            self.last_report_bytes = total_bytes
        self.last_emit = now
        self._publish_snapshot(now, force=force or changed_stage)

    def update(self, stage, completed=None, total=None, unit='', details='', *, force=False):
        if total is not None and (type(total) is not int or total < 0):
            raise ValueError('invalid stage total')
        if completed is not None and (type(completed) is not int or completed < 0):
            raise ValueError('invalid stage progress')
        with self.lock:
            changed = stage != self.stage
            if changed and self.tty and self.last_stage is not None:
                self.stream.write('\n')
            if changed:
                self.stage_epoch += 1
                self.last_count_bucket = None
            self.stage = stage
            self.completed, self.total = completed, total
            self.unit, self.details = unit, details
            self._emit(force=force, changed_stage=changed)
            self.last_stage = stage

    def network_start(self, key, label, total, *, sha=None, offset=0):
        with self.lock:
            if key in self.transfers:
                raise RuntimeError('duplicate transfer identity')
            phase_key = self.phase_aliases.get(label, sha)
            if self.stage == self.phase_byte_stage and phase_key in self.phase_artifacts:
                if total:
                    self._phase_size(phase_key,total)
                expected = self.phase_artifacts[phase_key][1]
                if offset < 0 or expected is not None and offset > expected:
                    raise RuntimeError('HTTPS offset exceeds planned phase artifact')
                self.phase_current += offset - self.phase_artifacts[phase_key][0]
                self.phase_artifacts[phase_key][0] = offset
            if sha is not None and total:
                self._volume_record(sha, total, offset)
            self.transfers[key] = {'name': label, 'current': offset, 'total': total, 'sha': sha,
                                   'phase_key': phase_key, 'epoch': self.stage_epoch}
            self._emit()

    def network_resume(self, key, previous_bytes):
        # Previously persisted bytes belong in the transfer bar but are not
        # new network traffic; never count them again on Range retries.
        with self.lock:
            transfer = self.transfers[key]
            transfer['current'] = previous_bytes
            sha, phase_key = transfer['sha'], transfer['phase_key']
            if transfer['epoch'] == self.stage_epoch and self.stage == self.phase_byte_stage and phase_key in self.phase_artifacts:
                self.phase_current += previous_bytes - self.phase_artifacts[phase_key][0]
                self.phase_artifacts[phase_key][0] = previous_bytes
            if sha in self.artifact_volume:
                self._volume_record(sha, self.artifact_volume[sha][1], previous_bytes)
            self._emit()

    def network_advance(self, key, amount):
        with self.lock:
            transfer = self.transfers[key]
            transfer['current'] += amount
            sha, phase_key = transfer['sha'], transfer['phase_key']
            if transfer['epoch'] == self.stage_epoch and self.stage == self.phase_byte_stage and phase_key in self.phase_artifacts:
                self.phase_current += transfer['current'] - self.phase_artifacts[phase_key][0]
                self.phase_artifacts[phase_key][0] = transfer['current']
            if sha in self.artifact_volume:
                self._volume_record(sha, self.artifact_volume[sha][1], transfer['current'])
            self.network_bytes += amount
            self._emit()

    def artifact_verified(self, sha, size):
        with self.lock:
            self._volume_record(sha, size, size)
            if self.stage == self.phase_byte_stage and sha in self.phase_artifacts:
                current, expected = self.phase_artifacts[sha]
                self._phase_size(sha,size)
                self.phase_current += size - current
                self.phase_artifacts[sha][0] = size
            self._emit()

    def phase_artifact_verified(self, identity, size):
        with self.lock:
            if self.stage == self.phase_byte_stage and identity in self.phase_artifacts:
                current, expected = self.phase_artifacts[identity]
                self._phase_size(identity,size)
                self.phase_current += size - current
                self.phase_artifacts[identity][0] = size
                self._emit()

    def artifact_discarded(self, sha):
        with self.lock:
            if sha in self.artifact_volume:
                self._volume_record(sha, self.artifact_volume[sha][1], 0)
            if self.stage == self.phase_byte_stage and sha in self.phase_artifacts:
                self.phase_current -= self.phase_artifacts[sha][0]
                self.phase_artifacts[sha][0] = 0
                self._emit()

    def network_end(self, key):
        with self.lock:
            self.transfers.pop(key)
            self._emit()

    def pip_update(self, snapshot):
        with self.lock:
            self.pip_bytes = snapshot['bytes']
            self._pip_transfer_active = snapshot['jobs']
            self.pip_active = self._pip_transfer_active + self._pip_closure_active
            self._emit()

    def closure_activity(self, delta):
        if type(delta) is not int or delta not in (-1, 1):
            raise RuntimeError('invalid native pip closure activity update')
        with self.lock:
            active = self._pip_closure_active + delta
            if active < 0:
                raise RuntimeError('native pip closure activity underflow')
            self._pip_closure_active = active
            self.pip_active = self._pip_transfer_active + active
            self._emit()

    def finish(self):
        with self.lock:
            self._emit(force=True)


def _pool_progress(stage, completed=None, total=None, unit='', details='', *, force=False):
    if _POOL_PROGRESS is not None:
        _POOL_PROGRESS.update(stage, completed, total, unit, details, force=force)



_STATIC_RECIPE_DEADLINE = contextvars.ContextVar('static_recipe_deadline', default=None)


def _static_recipe_timeout(timeout):
    """Honor one uninterrupted budget for each recipe, including lock waits."""
    deadline = _STATIC_RECIPE_DEADLINE.get()
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('static recipe exceeded versioned total deadline')
    return min(timeout, remaining)


def invoke(argv, *, cwd=None, capture=False, env=None, timeout=None):
    command = [str(v) for v in argv]
    if timeout is None:
        timeout = _operation_timeout()
    if type(timeout) not in (int, float) or not 0 < timeout:
        raise ValueError('invalid subprocess timeout')
    timeout = _static_recipe_timeout(timeout)
    if _POOL_PROGRESS is None:
        print('[pool]', ' '.join(command), flush=True)
        try:
            result = subprocess.run(command, cwd=cwd, env=env, check=True,
                                    text=True, stdout=subprocess.PIPE if capture else None,
                                    timeout=timeout)
        except subprocess.CalledProcessError as exc:
            if capture and exc.stdout:
                output = exc.stdout[-65536:]
                print('[pool] failed command captured stdout:', file=sys.stderr, flush=True)
                sys.stderr.write(output + ('' if output.endswith('\n') else '\n'))
                sys.stderr.flush()
            raise
        return result.stdout if capture else None

    # A disk-backed command log means git/apt/npm output cannot bury
    # useful progress. On errors only, retain the diagnostic tail.
    with tempfile.TemporaryFile(mode='w+b') as log:
        try:
            result = subprocess.run(command, cwd=cwd, env=env, check=False,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            log.seek(max(0, log.tell() - 8192))
            detail = log.read().decode(errors='replace')
            print('[pool] command timeout: ' + ' '.join(command) + '\n' + detail,
                  file=sys.stderr, flush=True)
            if capture:
                log.seek(0)
                raise subprocess.TimeoutExpired(exc.cmd,exc.timeout,output=log.read().decode(errors='replace')) from exc
            raise
        if result.returncode != 0:
            log.seek(max(0, log.tell() - 8192))
            detail = log.read().decode(errors='replace')
            print('[pool] command failed: ' + ' '.join(command) + '\n' + detail,
                  file=sys.stderr, flush=True)
            log.seek(0)
            raise subprocess.CalledProcessError(result.returncode, command,
                                                output=log.read().decode(errors='replace') if capture else None)
        if capture:
            log.seek(0)
            return log.read().decode('utf-8')
    return None


@_supervised_operation
def write_new(path, data):
    """Publish complete durable bytes exclusively; an interrupted write is not a record."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data if isinstance(data, bytes) else data.encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        _sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sri_parts(sri):
    if sri is None:
        return None
    if not isinstance(sri, str):
        raise RuntimeError('invalid package integrity token')
    candidates = []
    for token in sri.split():
        algorithm, sep, encoded = token.partition('-')
        if not sep or algorithm not in ('sha256', 'sha384', 'sha512'):
            raise RuntimeError('unsupported package integrity token')
        try:
            expected = base64.b64decode(encoded, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise RuntimeError('invalid package integrity base64') from exc
        if len(expected) != hashlib.new(algorithm).digest_size:
            raise RuntimeError('invalid package integrity length')
        candidates.append((algorithm, expected))
    if not candidates:
        raise RuntimeError('missing package integrity token')
    strongest = max(hashlib.new(algorithm).digest_size for algorithm, _ in candidates)
    return [part for part in candidates if hashlib.new(part[0]).digest_size == strongest]


@_supervised_operation
def verify_sri(path, sri):
    candidates = sri_parts(sri)
    if candidates is None:
        return
    checks = [(hashlib.new(algorithm), expected) for algorithm, expected in candidates]
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            for h, _ in checks: h.update(block)
    matched = [part for part, (h, expected) in zip(candidates, checks) if h.digest() == expected]
    if not matched:
        raise RuntimeError('integrity mismatch for cached package')
    return tuple(matched)


class DownloadIntegrityError(RuntimeError):
    """A completed transfer did not match its pinned integrity identity."""
    pass


class MetadataDecodeError(RuntimeError):
    """A metadata transfer completed with a corrupt/truncated transport encoding."""
    pass


def _retryable_network_error(exc):
    if isinstance(exc, (DownloadIntegrityError, MetadataDecodeError)):
        # A transport may terminate cleanly after truncated/corrupt framing.
        # Retry from the retained exact byte offset; the completed artifact
        # is accepted only after its pinned integrity verification.
        return True
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in DOWNLOAD_RETRY_HTTP
    if isinstance(exc, ssl.SSLCertVerificationError):
        return False
    # The direct HTTPS metadata transport raises socket.gaierror, not URLError.
    # Only EAI_AGAIN is transient; an absent name must remain a hard failure.
    if isinstance(exc, socket.gaierror):
        return exc.errno == socket.EAI_AGAIN
    if isinstance(exc, (TimeoutError, ConnectionError, http.client.IncompleteRead,
                        http.client.BadStatusLine, ssl.SSLEOFError)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason=exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError): return False
        if isinstance(reason, socket.gaierror): return reason.errno == socket.EAI_AGAIN
        return isinstance(reason, (TimeoutError, ConnectionError, OSError))
    return False


@functools.lru_cache(maxsize=1)
def _operation_timeout():
    # A limit on each operation, never on the complete acquisition job.
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned acquisition timeout policy')
    with policy.open('rb') as stream:
        controls = tomllib.load(stream)['acquisition']
    if 'pip_metadata_elementary_timeout_overrides' in controls:
        raise RuntimeError('Pip metadata cannot override the elementary operation limit')
    value = controls['timeout_seconds']
    if type(value) is not int or not 1 <= value <= 180:
        raise RuntimeError('invalid versioned operation timeout')
    return value


@functools.lru_cache(maxsize=1)
def _unregistered_work_timeout():
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned acquisition timeout policy')
    with policy.open('rb') as stream:
        value = tomllib.load(stream)['acquisition']['unregistered_work_timeout_seconds']
    if type(value) is not int or not 1 <= value <= 180:
        raise RuntimeError('invalid versioned unregistered work timeout')
    return value



def _bounded_completed(futures):
    pending = set(futures)
    while pending:
        settled = {future for future in pending if future.done()}
        if settled:
            pending.difference_update(settled)
            yield from settled
            continue
        completed, pending = concurrent.futures.wait(
            pending, timeout=_conda_progress_interval(),
            return_when=concurrent.futures.FIRST_COMPLETED)
        with _FUTURE_WAITS_LOCK:
            for future in pending:
                _verify_future_producer(future)
        yield from completed


class _OwnedFuture(concurrent.futures.Future):
    def __init__(self, *, executor=None):
        super().__init__()
        self.executor = executor
        self.producer = threading.current_thread() if executor is None else None
        self.completed_at = None

    def set_result(self, result):
        self.completed_at = time.monotonic()
        super().set_result(result)

    def set_exception(self, exception):
        self.completed_at = time.monotonic()
        super().set_exception(exception)


_FUTURE_WAITS = {}
_FUTURE_WAITS_LOCK = threading.Lock()


def _verify_future_producer(future, owner=None):
    seen = set()
    while isinstance(future, _OwnedFuture) and not future.done():
        producer = future.producer
        if producer is None:
            if not any(thread.is_alive() for thread in future.executor._threads):
                raise RuntimeError('queued metadata work has no live producer')
            break
        if not producer.is_alive():
            if future.done():
                break
            raise RuntimeError('future producer exited without a result')
        if producer in seen:
            raise RuntimeError('cyclic future dependency')
        seen.add(producer)
        owner = producer
        future = _FUTURE_WAITS.get(producer)
    completion = future.completed_at if isinstance(future, _OwnedFuture) and future.done() else None
    return owner, completion


def _shared_future_result(future):
    """Await the real owner, not a synthetic per-operation deadline.

    Independent operations belong to their producer. The acquisition
    supervisor observes the producer and its registered operations.
    """
    cadence = _conda_progress_interval()
    waiter = threading.current_thread()
    with _FUTURE_WAITS_LOCK:
        _FUTURE_WAITS[waiter] = future
    try:
        while not future.done():
            with _FUTURE_WAITS_LOCK:
                _verify_future_producer(future)
            concurrent.futures.wait((future,), timeout=cadence)
        return future.result(timeout=0)
    finally:
        with _FUTURE_WAITS_LOCK:
            actor = _actor(waiter)
            if actor is not None and future.done():
                with _OPERATION_ACTORS_LOCK:
                    actor.changed = time.monotonic()
            del _FUTURE_WAITS[waiter]


@contextlib.contextmanager
def _bounded_lock(lock):
    if not lock.acquire(timeout=_static_recipe_timeout(_operation_timeout())):
        raise TimeoutError('versioned acquisition lock deadline reached')
    try:
        yield
    finally:
        lock.release()


class _OwnedLock:
    def __init__(self):
        self.guard = threading.Lock()
        self.owner = None

    def __enter__(self):
        while True:
            with _bounded_lock(self.guard):
                owner = self.owner
                if owner is None:
                    self.owner = _OwnedFuture()
                    return
            _shared_future_result(owner)

    def __exit__(self, *_):
        with _bounded_lock(self.guard):
            finished = self.owner
            self.owner = None
        finished.set_result(None)


_NETWORK_ATTEMPT = contextvars.ContextVar('fetch_network_attempt', default=None)


class _NetworkAttempt:
    def __init__(self, limit):
        self.deadline = time.monotonic() + limit
        self.sockets = []
        self.lock = threading.Lock()
        self.timer = threading.Timer(self.remaining(), self.interrupt)
        self.timer.daemon = True
        self.timer.start()

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('dependency network attempt exceeded versioned deadline')
        return remaining

    def watch(self, sock):
        with self.lock:
            self.remaining()
            # Duplicate the transport descriptor, not the TLS session.
            # A plain socket can interrupt both a fresh TCP connection and a
            # reused SSLSocket without taking ownership of the live TLS object.
            self.sockets.append(socket.fromfd(sock.fileno(), sock.family,
                                              sock.type, sock.proto))

    def interrupt(self):
        with self.lock:
            for sock in self.sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self):
        self.timer.cancel()
        self.timer.join(timeout=_operation_timeout())
        if self.timer.is_alive():
            raise TimeoutError('network interrupt worker did not exit')
        for sock in self.sockets:
            sock.close()


def _network_remaining():
    attempt = _NETWORK_ATTEMPT.get()
    if attempt is None:
        raise RuntimeError('network operation has no mandatory monotonic deadline')
    return attempt.remaining()


@contextlib.contextmanager
def _network_deadline():
    inherited = _NETWORK_ATTEMPT.get()
    if inherited is not None:
        yield inherited
        return
    attempt = _NetworkAttempt(_operation_timeout())
    token = _NETWORK_ATTEMPT.set(attempt)
    try:
        try:
            yield attempt
        except Exception as exc:
            try:
                attempt.remaining()
            except TimeoutError as timeout:
                raise timeout from exc
            raise
        else:
            attempt.remaining()
    finally:
        _NETWORK_ATTEMPT.reset(token)
        attempt.close()


def _bounded_network_entrypoint(function):
    @functools.wraps(function)
    def execute(*args, **kwargs):
        # The caller is not required to establish the deadline: every public
        # low-level entrypoint owns one. Nested calls inherit the earlier limit.
        with _network_deadline():
            return function(*args, **kwargs)
    return execute


@functools.lru_cache(maxsize=1)
def _network_retries():
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned network retry policy')
    with policy.open('rb') as stream:
        controls = tomllib.load(stream)['acquisition']
    attempts = controls['network_attempts']
    backoffs = controls['network_retry_backoff_seconds']
    if (type(attempts) is not int or attempts < 1
            or not isinstance(backoffs, list) or len(backoffs) != attempts - 1
            or any(type(delay) is not int or delay < 0 for delay in backoffs)):
        raise RuntimeError('invalid versioned network retry policy')
    return attempts, tuple(backoffs)


def _network_retry(label, operation, *, cleanup=None):
    attempts, backoffs = _network_retries()
    if _NETWORK_ATTEMPT.get() is not None:
        raise RuntimeError('network retry cannot run inside an active transfer attempt')
    if cleanup is not None:
        cleanup()
    for attempt in range(1, attempts + 1):
        try:
            with _network_slots(), _registered_operation('HTTPS attempt', supervised=True), _network_deadline():
                return operation()
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            if not _retryable_network_error(exc): raise
            if cleanup is not None:
                cleanup()
            if attempt >= attempts: raise
            delay = backoffs[attempt - 1]
            detail=('HTTP '+str(exc.code)) if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
            print(f'[pool] network retry {attempt+1}/{attempts} in {delay}s after {detail}: {label}',
                  file=sys.stderr, flush=True)
            time.sleep(delay)
    raise AssertionError('unreachable network retry loop')


@functools.lru_cache(maxsize=1)
def _network_slots():
    """One HTTP budget across metadata and artifact worker pools."""
    return _NetworkSlots(_acquisition_workers())


class _NetworkSlots:
    def __init__(self, limit):
        self.limit = limit
        self.condition = threading.Condition()
        self.owners = set()

    def __enter__(self):
        with self.condition:
            owner = threading.current_thread()
            if owner in self.owners:
                raise RuntimeError('network slot acquisition is recursive')
            while len(self.owners) >= self.limit:
                if any(not thread.is_alive() for thread in self.owners):
                    raise RuntimeError('network slot owner exited without releasing its slot')
                self.condition.wait(timeout=_conda_progress_interval())
            self.owners.add(owner)

    def __exit__(self, *_):
        with self.condition:
            self.owners.remove(threading.current_thread())
            self.condition.notify()


_HTTPS_CONNECTIONS=threading.local()


def _drop_expected_https_connection(host):
    connections=getattr(_HTTPS_CONNECTIONS,'connections',None)
    if not connections:return
    connection=connections.pop(host,None)
    if connection is not None:
        try:connection.close()
        except OSError:pass


@_bounded_network_entrypoint
def _read_metadata_response(response, limit):
    """Read identity/gzip metadata with a hard decompressed-size bound."""
    headers=getattr(response,'headers',None)
    def header(name):
        if hasattr(response,'getheader'):
            return response.getheader(name,'') or ''
        return (headers.get(name,'') if headers is not None else '') or ''
    encoding=header('Content-Encoding').strip().lower()
    length=header('Content-Length')
    if length.isdigit() and int(length)>limit:
        raise RuntimeError('HTTPS response exceeds limit')
    if encoding in ('','identity'):
        chunks=[];count=0
        expected = int(length) if length.isdigit() else limit + 1
        target = min(expected, limit + 1)
        while count < target:
            _network_remaining()
            block=response.read(min(1048576,target-count))
            if not block:
                break
            chunks.append(block);count+=len(block)
        raw=b''.join(chunks)
        if length.isdigit() and len(raw) != int(length):
            raise MetadataDecodeError('truncated HTTPS metadata response')
    elif encoding=='gzip':
        try:
            chunks=[];count=0
            with gzip.GzipFile(fileobj=response,mode='rb') as stream:
                while count <= limit:
                    _network_remaining()
                    block=stream.read(min(1048576,limit+1-count))
                    if not block:
                        break
                    chunks.append(block);count+=len(block)
            raw=b''.join(chunks)
        except (OSError,EOFError) as exc:
            raise MetadataDecodeError('invalid gzip HTTPS metadata response') from exc
    else:
        raise RuntimeError('unsupported HTTPS metadata content encoding: '+encoding)
    if len(raw)>limit:raise RuntimeError('HTTPS response exceeds limit')
    return raw


def _validate_https_endpoint(url, expected_host=None):
    try:
        parsed=urllib.parse.urlsplit(url)
        port=parsed.port
    except (TypeError,ValueError) as exc:
        raise RuntimeError('invalid HTTPS endpoint') from exc
    if (parsed.scheme!='https' or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or port not in (None,443)
            or any(ord(char)<33 or ord(char)==127 for char in url)
            or (expected_host is not None and parsed.hostname!=expected_host)):
        raise RuntimeError('untrusted HTTPS endpoint or redirect')
    return parsed


class _ValidatedHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self,expected_host=None):
        self.expected_host=expected_host

    def redirect_request(self,req,fp,code,msg,headers,newurl):
        _validate_https_endpoint(newurl,self.expected_host)
        redirected = super().redirect_request(req,fp,code,msg,headers,newurl)
        if redirected is not None and req.get_method() == 'HEAD':
            redirected.method = 'HEAD'
        return redirected


_RESOLVE_HTTPS_ADDRESS = """
import json
import socket
import sys

try:
    addresses = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM)
except socket.gaierror as error:
    result = {"error": error.args}
else:
    result = {"addresses": addresses}
print(json.dumps(result))
"""


def _network_connect(address, timeout, source_address):
    # A socket timeout cannot interrupt a resolver blocked in getaddrinfo.
    # The subprocess is reaped before the caller releases its attempt slot.
    host, port = address
    try:
        resolved = subprocess.run(
            [sys.executable, '-IB', '-c', _RESOLVE_HTTPS_ADDRESS, host, str(port)],
            stdin=subprocess.DEVNULL, capture_output=True, check=True, text=True,
            timeout=min(timeout, _network_remaining()))
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError('dependency HTTPS name resolution exceeded its attempt deadline') from exc
    result = json.loads(resolved.stdout)
    if 'error' in result:
        raise socket.gaierror(*result['error'])
    last_error = None
    for family, kind, protocol, _canonical, destination in result['addresses']:
        sock = socket.socket(family, kind, protocol)
        try:
            sock.settimeout(min(timeout, _network_remaining()))
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(tuple(destination))
            _NETWORK_ATTEMPT.get().watch(sock)
            return sock
        except OSError as exc:
            sock.close()
            last_error = exc
    if last_error is not None:
        raise last_error
    raise OSError('HTTPS name resolution returned no stream addresses')


def _network_https_connection(host, **kwargs):
    connection = http.client.HTTPSConnection(host, **kwargs)
    connection._create_connection = _network_connect
    return connection


class _MonitoredHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, request):
        return self.do_open(_network_https_connection, request, context=self._context)


def _open_https(request, *, timeout, expected_host=None):
    _validate_https_endpoint(request.full_url,expected_host)
    return urllib.request.build_opener(
        _ValidatedHTTPSRedirect(expected_host), _MonitoredHTTPSHandler()).open(
        request,timeout=min(timeout, _network_remaining()))


@_bounded_network_entrypoint
def _read_expected_https_once(url, *, timeout, limit, user_agent, expected_host, accept=None):
    parsed=_validate_https_endpoint(url,expected_host)
    timeout = min(timeout, _network_remaining())
    connections=getattr(_HTTPS_CONNECTIONS,'connections',None)
    if connections is None:
        connections={}
        _HTTPS_CONNECTIONS.connections=connections
    connection=connections.get(expected_host)
    if connection is None:
        connection=_network_https_connection(expected_host,timeout=timeout)
        connections[expected_host]=connection
    else:
        connection.timeout = timeout
        if connection.sock is not None:
            _NETWORK_ATTEMPT.get().watch(connection.sock)
            connection.sock.settimeout(timeout)
    path=urllib.parse.urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
    try:
        headers={'User-Agent':user_agent,'Accept-Encoding':'gzip'}
        if accept is not None:headers['Accept']=accept
        connection.request('GET',path,headers=headers)
        response=connection.getresponse()
        if 300 <= response.status < 400:
            # Metadata endpoints are expected to be canonical. Preserve the
            # previous redirect validation path if an upstream starts redirecting.
            response.close()
            _drop_expected_https_connection(expected_host)
            headers={'User-Agent':user_agent,'Accept-Encoding':'gzip'}
            if accept is not None:headers['Accept']=accept
            request=urllib.request.Request(url,headers=headers)
            with _open_https(request,timeout=timeout,expected_host=expected_host) as redirected_response:
                redirected=urllib.parse.urlsplit(redirected_response.url)
                if redirected.scheme!='https' or redirected.hostname!=expected_host:
                    raise RuntimeError('untrusted HTTPS redirect host')
                raw=_read_metadata_response(redirected_response,limit)
        elif not 200 <= response.status < 300:
            # Status is sufficient for retry policy; never spend bandwidth/time
            # draining an error body that cannot participate in dependency identity.
            response.close()
            raise urllib.error.HTTPError(url,response.status,response.reason,response.headers,io.BytesIO(b''))
        else:
            raw=_read_metadata_response(response,limit)
    except BaseException:
        _drop_expected_https_connection(expected_host)
        raise
    return raw


def _read_https(url, *, timeout, limit, user_agent, expected_host=None, accept=None):
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise RuntimeError('untrusted HTTPS endpoint: '+str(url))
    label=(parsed.hostname or '')+parsed.path
    def read_once():
        _network_remaining()
        if expected_host is not None:
            return _read_expected_https_once(
                url,timeout=timeout,limit=limit,user_agent=user_agent,expected_host=expected_host,
                accept=accept)
        headers={'User-Agent':user_agent}
        if accept is not None:headers['Accept']=accept
        request=urllib.request.Request(url, headers=headers)
        with _open_https(request, timeout=timeout) as response:
            redirected=urllib.parse.urlsplit(response.url)
            if redirected.scheme != 'https': raise RuntimeError('untrusted HTTPS redirect')
            raw=_read_metadata_response(response,limit)
        if len(raw)>limit: raise RuntimeError('HTTPS response exceeds limit')
        return raw
    return _network_retry(label, read_once)


def fetch(url, path, *, sha=None, sri=None, limit=2**37, integrity_digests=None, on_block=None):
    """Resume a pinned HTTPS artifact without discarding verified final identity.

    Range responses must prove their exact starting offset and total length.
    The completed concatenation is accepted ONLY after its pinned SHA/SRI
    matches. An endpoint that ignores Range cannot silently restart a transfer.
    """
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username
            or parsed.password or parsed.fragment):
        raise RuntimeError('untrusted download endpoint: ' + str(url))
    path = Path(path)
    label = (parsed.hostname or '') + parsed.path
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeError('unsafe retained HTTPS artifact')
    if path.exists() and not (sha or sri):
        raise RuntimeError('unidentified prior artifact bytes cannot be resumed')
    if path.exists() and path.stat().st_size > limit:
        raise RuntimeError('retained partial exceeds download size limit')
    if path.exists() and (sha is not None or sri is not None):
        # An interrupted producer may already have written the entire object.
        # Only the pinned digest authorizes promotion, never its length alone.
        hashes = {algorithm: hashlib.new(algorithm) for algorithm in ('sha256', 'sha384', 'sha512')}
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1048576), b''):
                for value in hashes.values():
                    value.update(block)
        actual = hashes['sha256'].hexdigest()
        checks = sri_parts(sri) or ()
        if ((sha is None or actual == sha) and
                (not checks or any(hashes[algorithm].digest() == expected for algorithm, expected in checks))):
            if integrity_digests is not None:
                integrity_digests.update({algorithm: hashes[algorithm].digest()
                                          for algorithm in ('sha384', 'sha512')})
            return actual

    def transfer():
        offset = path.stat().st_size if path.exists() else 0
        # Roll an accepted HTTP Range transfer before the elementary-operation
        # deadline, without treating a deliberate segment boundary as a retry.
        # This supports arbitrarily large pinned artifacts on a slow link while
        # keeping EVERY individual HTTPS operation below the configured limit.
        margin = _conda_progress_interval()
        if not 0 < margin < _operation_timeout():
            raise RuntimeError('no valid streaming segment budget in acquisition policy')
        segment_deadline = time.monotonic() + _operation_timeout()
        headers = {'User-Agent': 'gpt-trace-dependency-pool/2',
                   'Accept-Encoding': 'identity'}
        if offset:
            headers['Range'] = 'bytes=' + str(offset) + '-'
        request = urllib.request.Request(url, headers=headers)
        with _open_https(request, timeout=_operation_timeout()) as response:
            if urllib.parse.urlsplit(response.url).scheme != 'https':
                raise RuntimeError('untrusted download redirect')
            status = response.status
            declared = response.headers.get('Content-Length', '')
            if status == 206 and offset:
                received_range = response.headers.get('Content-Range', '')
                matched = re.fullmatch(r'bytes ([0-9]+)-([0-9]+)/([0-9]+)', received_range)
                if matched is None:
                    raise RuntimeError('HTTPS resume has no exact Content-Range')
                begin, end, total = map(int, matched.groups())
                if begin != offset or end < begin or end + 1 != total or total > limit:
                    raise RuntimeError('HTTPS resume range differs from retained prefix')
                if declared.isdigit() and int(declared) != total - offset:
                    raise RuntimeError('HTTPS resume Content-Length contradicts its range')
            elif status == 200 and not offset:
                total = int(declared) if declared.isdigit() else None
                if total is not None and total > limit:
                    raise RuntimeError('download exceeds size limit')
            else:
                raise RuntimeError('HTTPS endpoint did not honor byte-range resume')
            size = offset
            segmented = False
            longest_read = 0.0
            view = _POOL_PROGRESS
            transfer_key = object()
            if view is not None:
                view.network_start(transfer_key, path.name, total or 0, sha=sha, offset=offset)
            try:
                mode = 'ab' if offset else 'wb' if path.exists() else 'xb'
                with path.open(mode) as stream:
                    while True:
                        _network_remaining()
                        if (size > offset and (total is None or size < total)
                                and time.monotonic() >= segment_deadline - margin - longest_read):
                            segmented = True
                            break
                        read_started = time.monotonic()
                        block = response.read(1048576)
                        longest_read = max(longest_read, time.monotonic() - read_started)
                        if not block:
                            break
                        size += len(block)
                        if size > limit or (total is not None and size > total):
                            raise RuntimeError('download exceeds declared artifact size')
                        stream.write(block)
                        if on_block is not None:
                            on_block(len(block))
                        if view is not None:
                            view.network_advance(transfer_key, len(block))
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                if view is not None:
                    view.network_end(transfer_key)
        if segmented:
            # The next independently supervised request MUST start at exactly
            # this persisted offset and finish with a verified full-file hash.
            return None
        if total is not None and size != total:
            raise MetadataDecodeError('truncated HTTPS artifact response')
        # Validate the FULL accumulated byte stream, including the retained prefix.
        hashes = {algorithm: hashlib.new(algorithm)
                  for algorithm in ('sha256', 'sha384', 'sha512')}
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1048576), b''):
                for value in hashes.values():
                    value.update(block)
        actual = hashes['sha256'].hexdigest()
        if sha is not None and actual != sha:
            path.unlink()
            if view is not None:
                view.artifact_discarded(sha)
            raise DownloadIntegrityError('HTTPS artifact sha256 mismatch: ' + str(path))
        checks = sri_parts(sri) or ()
        if checks and not any(hashes[algorithm].digest() == expected
                              for algorithm, expected in checks):
            path.unlink()
            if view is not None:
                view.artifact_discarded(view.phase_aliases.get(path.name))
            raise DownloadIntegrityError('HTTPS artifact SRI mismatch: ' + str(path))
        if integrity_digests is not None:
            integrity_digests.update({algorithm: hashes[algorithm].digest()
                                      for algorithm in ('sha384', 'sha512')})
        return actual

    # A successful segment does not consume a retry. Transport failures still
    # have the configured finite retry budget for each segment; none reset
    # or increase a single operation's 180-second deadline.
    while True:
        completed = _network_retry(label, transfer)
        if completed is not None:
            return completed


class _StaticGitReadCache:
    """Per-fetch Git tree/blob single-flight cache, bounded by the I/O worker budget.

    Git tree lookups remain scoped to the exact pinned mirror and commit. Blob
    bytes are shared across commits within that mirror only when the Git object
    identity is identical. Failures are propagated, never replaced by a guess.
    """
    def __init__(self, workers):
        from collections import OrderedDict
        if type(workers) is not int or workers < 1:
            raise RuntimeError('invalid static metadata worker capacity')
        self.lock = threading.RLock()
        self.trees = {}
        self.blobs = OrderedDict()
        self.blob_futures = {}
        self.blob_bytes = 0
        self.max_blob_bytes = MAX_SOURCE * workers

    def _tree_oid(self, mirror, commit, path):
        key = (str(mirror), commit, path)
        with self.lock:
            pending = self.trees.get(key)
            owner = pending is None
            if owner:
                pending = _OwnedFuture()
                self.trees[key] = pending
        if owner:
            try:
                raw = invoke(['git', '--git-dir', mirror, 'ls-tree', commit, '--', path],
                             capture=True).strip()
                if not raw:
                    oid = None
                else:
                    matched = re.fullmatch(r'100(?:644|755) blob ([0-9a-f]{40})\t.+', raw)
                    if matched is None:
                        raise RuntimeError('dependency source is not a regular Git file: ' + path)
                    oid = matched.group(1)
            except BaseException as exc:
                with self.lock:
                    self.trees.pop(key, None)
                pending.set_exception(exc)
            else:
                pending.set_result(oid)
        return _shared_future_result(pending)

    def _blob(self, mirror, oid):
        key = (str(mirror), oid)
        with self.lock:
            if key in self.blobs:
                self.blobs.move_to_end(key)
                return self.blobs[key]
            pending = self.blob_futures.get(key)
            owner = pending is None
            if owner:
                pending = _OwnedFuture()
                self.blob_futures[key] = pending
        if owner:
            try:
                raw = subprocess.check_output(
                    ['git', '--git-dir', str(mirror), 'cat-file', 'blob', oid],
                    timeout=_static_recipe_timeout(_operation_timeout()))
                if len(raw) > MAX_SOURCE:
                    raise RuntimeError('source metadata too large for Git object: ' + oid)
                content = raw.decode('utf-8')
            except BaseException as exc:
                with self.lock:
                    self.blob_futures.pop(key, None)
                pending.set_exception(exc)
            else:
                with self.lock:
                    self.blob_futures.pop(key, None)
                    size = len(raw)
                    if size <= self.max_blob_bytes:
                        while self.blobs and self.blob_bytes + size > self.max_blob_bytes:
                            _removed, old = self.blobs.popitem(last=False)
                            self.blob_bytes -= len(old.encode('utf-8'))
                        self.blobs[key] = content
                        self.blob_bytes += size
                pending.set_result(content)
        return _shared_future_result(pending)

    def read(self, mirror, commit, path, *, required=False):
        path = path.removeprefix('./')
        if not path or path.startswith('/') or '\\' in path or '\x00' in path or '..' in Path(path).parts:
            raise ValueError('unsafe Git dependency file: ' + path)
        oid = self._tree_oid(mirror, commit, path)
        if oid is None:
            if required:
                raise RuntimeError('missing source input ' + path + ' @ ' + commit)
            return None
        return self._blob(mirror, oid)


@contextlib.contextmanager
def _static_task_completions(ordered_tasks, workers, analyze, *, stage='Static task analysis'):
    """Publish actual completions without changing deterministic merge order."""
    completed = 0
    progress_lock = threading.Lock()

    def tracked(item):
        nonlocal completed
        deadline = _STATIC_RECIPE_DEADLINE.set(time.monotonic() + _operation_timeout())
        try:
            result = analyze(item)
            _static_recipe_timeout(_operation_timeout())
        finally:
            _STATIC_RECIPE_DEADLINE.reset(deadline)
        with progress_lock:
            completed += 1
            _pool_progress(stage, completed, len(ordered_tasks), 'recipes')
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers,
            thread_name_prefix='static-task-analysis') as executor:
        yield executor.map(tracked, ordered_tasks)


def _explore_static_task(pool, item, analyze, *, targets):
    """Reuse analysis at the same admitted commit, recipe, targets and resolver policy."""
    logical, task = item
    inputs = [logical, task, [target.as_dict() for target in targets], _resolver_runtime_identity()]
    identity, relative, row = _recipe_checkpoint(pool, inputs)
    if row is not None:
        raw = _planned_json(row)
        if row['identity'] != identity or row['task'] != logical:
            raise RuntimeError('static recipe checkpoint identity changed')
        native = row['native']
        if native is not None:
            mirror = Path(native[1])
            if mirror.is_absolute() or '..' in mirror.parts or mirror.parts[:1] != ('git',):
                raise RuntimeError('unsafe static recipe mirror checkpoint')
            native = (_coerce_target(native[0]), pool.stage / mirror, native[2], native[3], native[4])
        if not (pool.stage / relative).is_file():
            write_new(pool.stage / relative, raw)
        return (logical, row['plan'], row['groups'], row['apt'], row['upgrades'],
                row['vcs'], row['issues'], native)
    result = analyze(item)
    _, plan, groups, apt, upgrades, vcs, issues, native = result
    if not issues:
        if native is not None:
            target, mirror, commit, commands, extras = native
            native = (target.as_dict(), mirror.relative_to(pool.stage).as_posix(), commit, commands, sorted(extras))
        write_new(pool.stage / relative, json.dumps(
            {'identity': identity, 'task': logical, 'plan': plan, 'groups': groups,
             'apt': sorted(apt), 'upgrades': sorted(upgrades), 'vcs': sorted(vcs),
             'issues': issues, 'native': native}, sort_keys=True))
    return result


def _merge_static_task_result(result, task_plan, groups, apt_requested, apt_upgrade_tasks,
                              vcs, issues):
    """Preserve the old sorted-task aggregation order, without shared worker writes."""
    logical, plan, own_groups, own_apt, own_upgrades, own_vcs, own_issues = result[:7]
    if logical in task_plan:
        raise RuntimeError('duplicate static analysis task identity: ' + logical)
    task_plan[logical] = plan
    for key, group in own_groups.items():
        previous = groups.get(key)
        if previous is None:
            groups[key] = group
            continue
        if (previous['target'] != group['target']
                or previous['requirements'] != group['requirements']
                or previous['constraints'] != group['constraints']
                or previous['preferred_versions'] != group['preferred_versions']
                or previous['no_deps'] is not group['no_deps']):
            raise RuntimeError('inconsistent static pip closure identity: ' + key)
        previous['required'] = previous['required'] or group['required']
        for task in group['tasks']:
            if task not in previous['tasks']:
                previous['tasks'].append(task)
        previous['steps'].extend(group['steps'])
    apt_requested.update(own_apt)
    apt_upgrade_tasks.update(own_upgrades)
    vcs.update(own_vcs)
    issues.extend(own_issues)


def git_file(mirror, commit, path, *, required=False):
    path=path.removeprefix('./')
    if not path or path.startswith('/') or '\\' in path or '\x00' in path or '..' in Path(path).parts:
        raise ValueError('unsafe Git dependency file: '+path)
    raw=invoke(['git','--git-dir',mirror,'ls-tree',commit,'--',path],capture=True).strip()
    if not raw:
        if required: raise RuntimeError('missing source input '+path+' @ '+commit)
        return None
    if not re.fullmatch(r'100(?:644|755) blob [0-9a-f]{40}\t.+',raw):
        raise RuntimeError('dependency source is not a regular Git file: '+path)
    result=subprocess.check_output(['git','--git-dir',str(mirror),'show',commit+':'+path],timeout=60)
    if len(result)>MAX_SOURCE: raise RuntimeError('source metadata too large: '+path)
    return result.decode('utf-8')



def git_files_named(mirror, commit, basename, *, limit=64):
    """List pinned regular Git files by basename without repository-specific paths."""
    if (not isinstance(basename,str) or not basename or '/' in basename or '\\' in basename
            or basename in {'.','..'} or type(limit) is not int or limit<1):
        raise ValueError('invalid Git basename search')
    raw=invoke(['git','--git-dir',mirror,'ls-tree','-r','--name-only',commit],capture=True)
    rows=[]
    for item in raw.splitlines():
        path=item.strip()
        if path and Path(path).name==basename:
            if path.startswith('/') or '..' in Path(path).parts or '\\' in path:
                raise RuntimeError('unsafe Git tree path')
            rows.append(path)
            if len(rows)>limit:raise RuntimeError('Git basename search exceeds finite bound: '+basename)
    return sorted(set(rows))

@functools.lru_cache(maxsize=1)
def _git_acquisition_controls():
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned Git acquisition controls')
    with policy.open('rb') as stream:
        acquisition = tomllib.load(stream)['acquisition']
    keys = ('git_fetch_workers', 'git_fetch_batch_size', 'git_fetch_attempts',
            'git_fetch_attempt_timeout_seconds')
    values = {key: acquisition.get(key) for key in keys}
    if any(type(value) is not int or value < 1 for value in values.values()):
        raise RuntimeError('invalid versioned Git acquisition controls')
    if values['git_fetch_workers'] > _acquisition_workers():
        raise RuntimeError('Git worker budget exceeds acquisition worker budget')
    if values['git_fetch_attempt_timeout_seconds'] > _operation_timeout():
        raise RuntimeError('Git attempt deadline exceeds versioned elementary budget')
    backoff = acquisition.get('git_fetch_retry_backoff_seconds')
    if (not isinstance(backoff, list)
            or len(backoff) != values['git_fetch_attempts'] - 1
            or any(type(value) is not int or value < 0 for value in backoff)):
        raise RuntimeError('invalid versioned Git retry backoff schedule')
    return {**values, 'git_fetch_retry_backoff_seconds': tuple(backoff)}


_GIT_MIRROR_LOCK_GUARD = threading.Lock()
_GIT_MIRROR_LOCKS = {}


def _git_mirror_lock(folder):
    key = str(Path(folder).absolute())
    with _GIT_MIRROR_LOCK_GUARD:
        if key not in _GIT_MIRROR_LOCKS:
            _GIT_MIRROR_LOCKS[key] = _OwnedLock()
        return _GIT_MIRROR_LOCKS[key]


def _git_clear_failed_fetch_locks(folder):
    """Discard only Git transaction locks after the supervised process exits.

    The caller owns the exclusive per-mirror acquisition lock. Interrupted
    shallow fetches otherwise turn every subsequent retry into 'shallow.lock
    exists', even though the remote stream error was transient.
    """
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise RuntimeError('unsafe interrupted Git mirror')
    owner = folder.stat().st_uid
    for base, directories, names in os.walk(folder, followlinks=False):
        for name in directories:
            if (Path(base) / name).is_symlink():
                raise RuntimeError('unsafe symlink in interrupted Git mirror')
        for name in names:
            if not name.endswith('.lock'):
                continue
            path = Path(base) / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != owner:
                raise RuntimeError('unsafe interrupted Git lock: ' + str(path))
            path.unlink()


_GIT_RECEIVED = re.compile(
    rb'Receiving objects:\s*\d+%\s*\(\d+/\d+\),\s*'
    rb'(\d+(?:\.\d+)?)\s*(bytes|KiB|MiB|GiB)\b')
_GIT_BYTE_UNITS = {'bytes': 1, 'KiB': 1024, 'MiB': 1048576, 'GiB': 1073741824}


class _GitVerifiedTransfer:
    """Publish only byte totals reported by Git's actual pack receiver."""
    def __init__(self, repo):
        self.view = _POOL_PROGRESS
        self.identity = object()
        self.pending = b''
        self.reported = 0
        if self.view is not None:
            self.view.network_start(self.identity, 'Git ' + repo, 0)

    def feed(self, payload):
        if self.view is None:
            return
        segments = (self.pending + payload).replace(b'\r', b'\n').split(b'\n')
        self.pending = segments.pop()[-8192:]
        for segment in segments:
            self._observe(segment)

    def _observe(self, line):
        match = _GIT_RECEIVED.match(line)
        if match is None:
            return
        # Use only Git's own observed pack-byte counters; never elapsed-time
        # heartbeats or remotely supplied progress messages.
        amount = match.group(1).decode('ascii')
        whole, dot, fraction = amount.partition('.')
        factor = _GIT_BYTE_UNITS[match.group(2).decode('ascii')]
        measured = int(whole) * factor
        if dot:
            measured += int(fraction) * factor // (10 ** len(fraction))
        if measured > self.reported:
            self.view.network_advance(self.identity, measured - self.reported)
            self.reported = measured

    def close(self):
        if self.view is not None:
            if self.pending:
                self._observe(self.pending)
            self.view.network_end(self.identity)


def _git_run_fetch(command, *, timeout, repo):
    """Supervise the complete Git process group and read live transfer proof."""
    progress = _GitVerifiedTransfer(repo)
    process = None
    tail = bytearray()
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   start_new_session=True)
        assert process.stderr is not None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout,
                                                stderr=bytes(tail).decode(errors='replace'))
            readable, _, _ = select.select(
                [process.stderr], [], [], min(remaining, _conda_progress_interval()))
            if not readable:
                continue
            data = os.read(process.stderr.fileno(), 65536)
            if not data:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout,
                                                    stderr=bytes(tail).decode(errors='replace'))
                result = process.wait(timeout=remaining)
                return subprocess.CompletedProcess(
                    command, result, stdout='', stderr=bytes(tail).decode(errors='replace'))
            tail.extend(data)
            if len(tail) > 16384:
                del tail[:-16384]
            progress.feed(data)
    except BaseException:
        if process is not None:
            _stop_native_process_group(process, cleanup_limit=_operation_timeout(),
                                       cadence=_conda_progress_interval())
        raise
    finally:
        if process is not None and process.stderr is not None:
            process.stderr.close()
        progress.close()


def _git_fetch(folder, repo, refspecs, *, explicit_tags=False, timeout=None, refetch=False):
    """Retry the exact immutable ref request with independently bounded attempts.

    Only GitHub is admitted; no alternate remote or revision is substituted.
    Every requested tree/blob is checked by the caller before publication.
    """
    controls = _git_acquisition_controls()
    attempt_limit = controls['git_fetch_attempt_timeout_seconds']
    if timeout is not None:
        if type(timeout) not in (int, float) or not 0 < timeout <= attempt_limit:
            raise ValueError('Git attempt deadline exceeds versioned subprocess budget')
        attempt_limit = timeout
    if not REPO.fullmatch(repo):
        raise RuntimeError('untrusted Git repo')
    refs = tuple(str(value) for value in refspecs)
    if (not refs or (explicit_tags and refs != ('+refs/tags/*:refs/tags/*',))
            or (not explicit_tags and any(COMMIT.fullmatch(ref) is None for ref in refs))):
        raise RuntimeError('invalid Git fetch refspec')
    command = ['git', '-c', 'protocol.file.allow=never', '--git-dir', str(folder),
               'fetch', '--progress', '--no-recurse-submodules',
               '--no-auto-maintenance', '--no-write-fetch-head', '--depth=1']
    if refetch:
        command.append('--refetch')
    if not explicit_tags:
        command.append('--no-tags')
    command.extend(['https://github.com/' + repo + '.git', *refs])
    with _git_mirror_lock(folder):
        last_detail = 'Git fetch did not complete'
        attempts = controls['git_fetch_attempts']
        for attempt in range(1, attempts + 1):
            try:
                with _registered_operation('Git fetch attempt', limit=attempt_limit, supervised=True):
                    result = _git_run_fetch(command, timeout=attempt_limit, repo=repo)
                if result.returncode == 0:
                    return
                last_detail = (result.stderr or result.stdout
                               or ('exit status ' + str(result.returncode))).strip()
            except subprocess.TimeoutExpired as exc:
                detail = exc.stderr or ''
                if isinstance(detail, bytes):
                    detail = detail.decode(errors='replace')
                last_detail = 'Git fetch attempt timed out after ' + str(round(attempt_limit, 2)) + 's'
                if detail:
                    last_detail += ': ' + detail[-500:]
            # Popen has observed EOF or terminated its private process group.
            # No Git writer from this transaction remains while locks are cleared.
            _git_clear_failed_fetch_locks(folder)
            last_detail = last_detail[-500:]
            if attempt < attempts:
                delay = controls['git_fetch_retry_backoff_seconds'][attempt - 1]
                print(f'[pool] git fetch retry {attempt + 1}/{attempts} in {delay}s: {repo}: {last_detail}',
                      file=sys.stderr, flush=True)
                time.sleep(delay)
        raise RuntimeError('Git fetch failed after ' + str(attempts)
                           + ' attempts for ' + repo + ': ' + last_detail)


def _git_has_commit(folder, commit):
    if not COMMIT.fullmatch(str(commit)):
        raise RuntimeError('invalid pinned Git commit')
    return subprocess.run(
        ['git','--git-dir',str(folder),'cat-file','-e',str(commit)+'^{commit}'],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=_operation_timeout()).returncode==0


def _git_tree_closure_issue(folder, commits):
    """Prove every pinned commit's reachable trees and blobs exist.

    ``cat-file -e <sha>^{commit}`` proves only the commit header: a retained
    shallow/borrowed object store can still lack the trees needed by checkout.
    A scoped connectivity check audits the complete object closure without
    depending on unrelated dangling objects or fetching from the network.
    """
    refs = tuple(sorted(set(commits)))
    if not refs or any(not isinstance(ref, str) or COMMIT.fullmatch(ref) is None for ref in refs):
        raise RuntimeError('invalid pinned Git tree-closure inputs')
    try:
        result = subprocess.run(
            ['git', '--git-dir', str(folder), 'fsck', '--full', '--connectivity-only',
             '--no-reflogs', '--no-progress', '--no-dangling', *refs],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=_operation_timeout())
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('pinned Git tree-closure verification timed out') from exc
    if result.returncode == 0:
        return None
    return (result.stderr or result.stdout or ('git fsck exited '+str(result.returncode)))[-2000:]


def _git_ensure_complete(folder, repo, commits):
    """Repair missing objects only from the same immutable, pinned Git refs.

    Never accept a commit object as proof of the corresponding source tree.
    A failed refetch is fatal; no alternate source, static approximation or
    non-identical revision is substituted.
    """
    refs = tuple(sorted(set(commits)))
    if not REPO.fullmatch(repo) or not refs or any(COMMIT.fullmatch(ref) is None for ref in refs):
        raise RuntimeError('invalid pinned Git mirror requirements')
    missing = [ref for ref in refs if not _git_has_commit(folder, ref)]
    batch_size = _git_acquisition_controls()['git_fetch_batch_size']
    for start in range(0, len(missing), batch_size):
        _git_fetch(folder, repo, missing[start:start + batch_size])
    issue = _git_tree_closure_issue(folder, refs)
    if issue is not None:
        # Repeating a normal fetch is insufficient: Git can decide the commit
        # already exists although a nested tree or blob was lost on recovery.
        print('[pool] incomplete pinned Git object graph; refetching exact commits: '
              + repo, flush=True)
        for start in range(0, len(refs), batch_size):
            _git_fetch(folder, repo, refs[start:start + batch_size], refetch=True)
        issue = _git_tree_closure_issue(folder, refs)
        if issue is not None:
            raise RuntimeError('pinned Git tree/blob closure remains incomplete for '
                               + repo + ': ' + issue)
    for ref in refs:
        if not _git_has_commit(folder, ref):
            raise RuntimeError('pinned Git commit disappeared after verification: ' + repo + '@' + ref)


def mirror_commits(root, repo, commits, *, label='git'):
    if not REPO.fullmatch(repo) or not commits or any(not COMMIT.fullmatch(x) for x in commits):
        raise RuntimeError('untrusted Git repo/commit')
    folder=root/label/(repo.replace('/','_')+'.git')
    folder.parent.mkdir(exist_ok=True)
    if folder.exists() or folder.is_symlink():
        if folder.is_symlink() or not folder.is_dir():
            raise RuntimeError('unsafe retained Git mirror')
        if invoke(['git','--git-dir',folder,'rev-parse','--is-bare-repository'],capture=True).strip()!='true':
            raise RuntimeError('retained Git repository is not bare')
    else:
        invoke(['git','init','--bare','--quiet',folder])
    _git_ensure_complete(folder, repo, commits)
    # A bare mirror fetched by raw commit SHA has no heads.  `git clone`
    # then considers it an empty repository, despite having every Git object,
    # and a subsequent checkout fails with "unable to read tree".  Publish
    # verified, immutable commit refs under a private namespace so local
    # metadata checkouts have a real advertised source graph.
    for ref in sorted(commits):
        name = 'refs/heads/gpttrace-pinned-' + ref
        invoke(['git', '--git-dir', folder, 'update-ref', name, ref])
    return folder



def _source_requires_version_refs(mirror, commit):
    """Detect generic source-version tooling that reads Git refs at build time."""
    needles=('setuptools_scm','versioneer','git describe','git tag --','git for-each-ref')
    for filename in ('pyproject.toml','setup.cfg','setup.py','versioneer.py','_version.py'):
        text=git_file(mirror,commit,filename)
        if text and any(token in text for token in needles):
            return True
    return False


def ensure_version_refs(folder, repo, commits, *, retained=None):
    """Freeze tag refs only for sources whose build metadata consumes Git refs."""
    if retained is None:
        if not any(_source_requires_version_refs(folder,commit) for commit in commits):
            return {}
        _git_fetch(folder,repo,['+refs/tags/*:refs/tags/*'],explicit_tags=True)
    elif not retained:
        return {}
    raw=invoke(['git','--git-dir',folder,'show-ref','--tags','-d'],capture=True)
    refs={}
    for line in raw.splitlines():
        match=re.fullmatch(r'([0-9a-f]{40})\s+(refs/tags/[^\s]+)',line)
        if match:refs[match.group(2)]=match.group(1)
    if not refs:
        raise RuntimeError('source version metadata requires Git tags but none were frozen: '+repo)
    if retained is not None and refs != retained:
        raise RuntimeError('retained Git version refs differ from the explored source: ' + repo)
    return dict(sorted(refs.items()))


def _acquire_git_mirrors(stage, repositories, *, label='git', freeze_version_refs=False, retained_refs=None):
    """Fetch independent repositories concurrently within the acquisition I/O budget."""
    ordered=[(repo,tuple(sorted(commits))) for repo,commits in sorted(repositories.items()) if commits]
    if not ordered:return {},{}
    try:
        cpu_capacity=len(os.sched_getaffinity(0))
    except OSError as exc:
        raise RuntimeError('CPU affinity is unavailable for Git acquisition') from exc
    if cpu_capacity<1:
        raise RuntimeError('CPU affinity is empty for Git acquisition')
    # Git fetch performs pack inflation/indexing and filesystem writes, unlike the
    # metadata-only HTTP resolver. Bound Git concurrency by actual CPU capacity.
    workers=min(_acquisition_workers(), _git_acquisition_controls()['git_fetch_workers'],
                cpu_capacity, len(ordered))
    phase = 'Git mirrors: ' + label
    if _POOL_PROGRESS is not None:
        _pool_progress(phase,0,len(ordered),'repositories',f'{workers} workers')
    else:
        print(f'[pool] {label} mirrors: {len(ordered)} repositories with {workers} workers',flush=True)
    def acquire(repo,commits):
        mirror=mirror_commits(stage,repo,set(commits),label=label)
        if retained_refs is not None:
            refs = ensure_version_refs(mirror, repo, commits, retained=retained_refs[repo])
        else:
            refs = ensure_version_refs(mirror, repo, commits) if freeze_version_refs else {}
        return repo,mirror,refs
    futures=[];results={};refs={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers,
                                               thread_name_prefix=label+'-mirror') as executor:
        futures=[executor.submit(acquire,repo,commits) for repo,commits in ordered]
        try:
            for future in _bounded_completed(futures):
                repo,mirror,version_refs=_shared_future_result(future)
                results[repo]=mirror;refs[repo]=version_refs
                _pool_progress(phase,len(results),len(ordered),'repositories',f'{workers} workers')
        except BaseException:
            for future in futures:future.cancel()
            raise
    return ({repo:results[repo] for repo,_commits in ordered},
            {repo:refs[repo] for repo,_commits in ordered})


def ensure_commit(stage,repo,commit,*,label='git-extra'):
    # The same full-tree requirement applies to dynamically discovered VCS
    # dependencies; the old commit-header-only check could accept a broken CAS.
    return mirror_commits(stage,repo,{commit},label=label)


def vcs_reference(value):
    """Recognize both pip legacy URLs and PEP 508 direct Git references."""
    value = value.strip()
    match = re.fullmatch(r'(?:[A-Za-z0-9_.-]+(?:\[[^]\n]+\])?\s*@\s*)?(git\+https://[^\s]+)', value)
    if match:
        return match.group(1)
    return None


def parse_requirements(text, filename, get_file, *, seen=None, constraint=False):
    """Return requirements, VCS references and CONSTRAINTS independently."""
    seen = set() if seen is None else seen
    key = (filename, constraint)
    if key in seen: return set(), set(), set()
    seen.add(key)
    specs, git, constraints = set(), set(), set()
    for original in text.replace('\\\n', '').splitlines():
        value = original.strip()
        if not value or value.startswith('#'): continue
        if value.startswith(('-r ', '--requirement ', '-c ', '--constraint ')):
            flag, child = value.split(maxsplit=1)
            if child.startswith(('/', 'http')) or '..' in Path(child).parts:
                raise RuntimeError('unsafe pip included requirements: ' + value)
            sub = str(Path(filename).parent / child)
            is_constraint = constraint or flag in ('-c', '--constraint')
            a, b, c = parse_requirements(get_file(sub, required=True), sub, get_file,
                                          seen=seen, constraint=is_constraint)
            specs.update(a); git.update(b); constraints.update(c)
            continue
        if value.startswith(('-e ', '--editable ')):
            target = value.split(maxsplit=1)[1]
            ref = vcs_reference(target)
            if ref:
                if constraint: raise RuntimeError('VCS dependency in constraints')
                git.add(ref)
                continue
            if target in ('.', './') or target.startswith(('./', '.[', '/testbed')):
                continue
            raise RuntimeError('unresolved editable dependency: ' + value)
        ref = vcs_reference(value)
        if ref:
            if constraint: raise RuntimeError('VCS dependency in constraints')
            git.add(ref)
            continue
        if value.startswith('-') or value.startswith(('https://', 'http://')):
            raise RuntimeError('unsupported pip requirement directive: ' + value)
        # A comment after whitespace is not part of a PEP 508 requirement.
        value = re.split(r'\s+#', value, maxsplit=1)[0].strip()
        (constraints if constraint else specs).add(value)
    return specs, git, constraints



def _poetry_version_spec(name, value):
    """Translate the finite Poetry constraint forms used by pinned inputs to PEP 440."""
    if not isinstance(value, str):
        raise ValueError('Poetry dependency version is not a string: ' + name)
    value = value.strip()
    if value in ('', '*'):
        return name
    if '||' in value:
        raise ValueError('unsupported Poetry disjunction for ' + name)
    if value.startswith('^'):
        base = value[1:]
        if not re.fullmatch(r'\d+(?:\.\d+){0,3}(?:[A-Za-z0-9.+-]*)?', base):
            raise ValueError('unsupported Poetry caret version for ' + name + ': ' + value)
        release = base.split('-', 1)[0].split('+', 1)[0]
        numeric = []
        for part in release.split('.'):
            match = re.match(r'(\d+)', part)
            if not match: break
            numeric.append(int(match.group(1)))
        while len(numeric) < 3: numeric.append(0)
        major, minor, patch = numeric[:3]
        if major:
            upper = f'{major + 1}.0.0'
        elif minor:
            upper = f'0.{minor + 1}.0'
        else:
            upper = f'0.0.{patch + 1}'
        return name + '>=' + base + ',<' + upper
    if value.startswith('~') and not value.startswith('~='):
        base = value[1:]
        if not re.fullmatch(r'\d+(?:\.\d+){0,3}(?:[A-Za-z0-9.+-]*)?', base):
            raise ValueError('unsupported Poetry tilde version for ' + name + ': ' + value)
        numeric = [int(x) for x in re.findall(r'^\d+|\.(\d+)', base) if x != '']
        # re.findall with a capture is awkward for the first component; derive
        # the release again without ever evaluating project code.
        release = base.split('-', 1)[0].split('+', 1)[0]
        parts = [int(re.match(r'\d+', x).group()) for x in release.split('.') if re.match(r'\d+', x)]
        if len(parts) <= 1:
            upper = f'{parts[0] + 1}.0.0'
        else:
            upper = f'{parts[0]}.{parts[1] + 1}.0'
        return name + '>=' + base + ',<' + upper
    if re.fullmatch(r'\d+(?:\.\d+)*(?:[A-Za-z0-9.+-]*)?', value):
        return name + '==' + value
    if re.fullmatch(r'\d+(?:\.\d+)*\.\*', value):
        return name + '==' + value
    if value.startswith(('=', '<', '>', '!', '~=')):
        return name + value
    # Comma-separated standard constraints such as ">=1,<2".
    if any(value.startswith(prefix) for prefix in ('>=', '<=', '!=', '==')):
        return name + value
    raise ValueError('unsupported Poetry dependency version for ' + name + ': ' + value)


def _normalized_package_name(value):
    return re.sub(r'[-_.]+', '-', str(value)).lower()


def _self_extra_reference(requirement, project_name):
    """Return extras for a local self-reference, or None for a normal requirement."""
    if not isinstance(requirement, str) or not isinstance(project_name, str) or not project_name:
        return None
    head = requirement.split(';', 1)[0].strip()
    match = re.fullmatch(r'([A-Za-z0-9_.-]+)(?:\[([^]]*)\])?', head)
    if not match or _normalized_package_name(match.group(1)) != _normalized_package_name(project_name):
        return None
    extras = tuple(x.strip() for x in (match.group(2) or '').split(',') if x.strip())
    return extras


def static_project(file, *, extra_groups=()):
    """Interpret declarative pyproject metadata without executing a backend.

    PEP 621 self-referential extras (for example a project extra referenced
    from another local extra) are recursively expanded from the same pinned file. They
    must never cause the fetcher to resolve a different, published copy of the
    project from PyPI.
    """
    if not file: return set(),set(),[]
    issues=[]; deps=set();git=set()
    data=tomllib.loads(file)
    project=data.get('project',{})
    if not isinstance(project, dict):
        return set(),set(),['invalid PEP621 project table']
    raw_dependencies = project.get('dependencies', [])
    if not isinstance(raw_dependencies, list):
        issues.append('invalid PEP621 dependencies')
    else:
        deps.update(raw_dependencies)
    build_requires = data.get('build-system',{}).get('requires',[])
    if not isinstance(build_requires, list): issues.append('invalid build-system requires')
    for k in ('dependencies','optional-dependencies'):
        if k in project.get('dynamic',[]):issues.append('dynamic PEP621 '+k)

    optional = project.get('optional-dependencies',{})
    if optional is None: optional = {}
    if not isinstance(optional, dict):
        issues.append('invalid PEP621 optional-dependencies table')
        optional = {}
    project_name = project.get('name')
    visited=set()
    def add_pep621_group(group, stack=()):
        if group in stack:
            issues.append('recursive PEP621 self extra: '+' -> '.join((*stack,group)))
            return
        if group in visited:
            return
        items=optional.get(group)
        if items is None:
            return
        if not isinstance(items,list):
            issues.append('invalid PEP621 optional dependency group '+group)
            return
        visited.add(group)
        for item in items:
            if not isinstance(item,str):
                issues.append('non-string PEP621 optional dependency in '+group)
                continue
            nested=_self_extra_reference(item,project_name)
            if nested is not None:
                for child in nested:
                    add_pep621_group(child,(*stack,group))
                continue
            deps.add(item)
    requested_groups = set(optional) if '*' in extra_groups else set(extra_groups)
    for group in sorted(requested_groups):
        add_pep621_group(group)

    pdm=data.get('tool',{}).get('pdm',{})
    for group,items in pdm.get('dev-dependencies',{}).items():
        if group in extra_groups or '*' in extra_groups:
            if isinstance(items, list): deps.update(items)
            else: issues.append('invalid PDM dependency group '+group)
    poetry=data.get('tool',{}).get('poetry',{})
    poetry_extras = poetry.get('extras', {}) if isinstance(poetry.get('extras', {}), dict) else {}
    selected_optional = set()
    for group,names in poetry_extras.items():
        if group in extra_groups or '*' in extra_groups:
            if isinstance(names,list): selected_optional.update(str(name) for name in names)
            else: issues.append('invalid Poetry extra '+group)
    poetry_dependencies = poetry.get('dependencies', {})
    if isinstance(poetry_dependencies, dict):
        for name,spec in poetry_dependencies.items():
            if name=='python':continue
            optional_dep = isinstance(spec,dict) and spec.get('optional') is True
            if optional_dep and name not in selected_optional:
                continue
            try:
                if isinstance(spec,str):
                    deps.add(_poetry_version_spec(name,spec))
                elif isinstance(spec,dict):
                    if 'git' in spec:
                        url = spec.get('git')
                        ref = spec.get('rev') or spec.get('tag') or spec.get('branch')
                        if (not isinstance(url,str) or
                                not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?',url)):
                            raise ValueError('untrusted Poetry Git dependency '+name)
                        direct = name+' @ git+'+url
                        if isinstance(ref,str) and ref: direct += '@'+ref
                        git.add(vcs_reference(direct) or direct)
                    elif isinstance(spec.get('version'),str):
                        deps.add(_poetry_version_spec(name,spec['version']))
                    else:
                        raise ValueError('unresolved Poetry dependency '+name)
                else:
                    raise ValueError('unresolved Poetry dependency '+name)
            except ValueError as exc:
                issues.append(str(exc))
    elif poetry_dependencies:
        issues.append('invalid Poetry dependencies table')
    poetry_dev = poetry.get('dev-dependencies',{})
    if ('dev' in extra_groups or 'test' in extra_groups or '*' in extra_groups):
        if isinstance(poetry_dev,dict):
            for name,spec in poetry_dev.items():
                try:
                    if isinstance(spec,str): deps.add(_poetry_version_spec(name,spec))
                    elif isinstance(spec,dict) and isinstance(spec.get('version'),str):
                        deps.add(_poetry_version_spec(name,spec['version']))
                    else: issues.append('unresolved Poetry dev dependency '+name)
                except ValueError as exc: issues.append(str(exc))
        elif poetry_dev:
            issues.append('invalid Poetry dev dependency table')
    for row in list(deps):
        if not isinstance(row,str):
            deps.remove(row); issues.append('non-string Python dependency metadata'); continue
        ref=vcs_reference(row)
        if ref:
            deps.remove(row);git.add(ref)
    return deps,git,issues

def _declarative_local_metadata(get_file, target, extras, commands):
    """Classify local dependency declarations without running build code.

    PEP 621 permits a dynamic version without making dependencies dynamic.
    Legacy setuptools config may also own requirements while setup.py supplies
    only the version, extension modules or other non-dependency arguments.
    A non-declarative dependency source is a native metadata request, not a
    partially evaluated dependency graph.
    """
    raw = get_file('pyproject.toml')
    if not raw:
        return None
    data = tomllib.loads(raw)
    build = data.get('build-system')
    if (not isinstance(build, dict) or 'backend-path' in build
            or not isinstance(build.get('requires'), list)
            or not all(isinstance(row, str) for row in build['requires'])):
        return None
    backend = build.get('build-backend', 'setuptools.build_meta:__legacy__')
    if backend not in ('setuptools.build_meta', 'setuptools.build_meta:__legacy__', 'mesonpy'):
        return None
    build_requirements = [_parse_registry_requirement(row) for row in build['requires']]
    parsed = configparser.ConfigParser(interpolation=None)
    cfg = None
    if backend == 'mesonpy':
        # Meson-python reads PEP 621 metadata, not setuptools configuration.
        # An explicit non-isolated install uses the recipe's environment and
        # does not invoke the isolated build-requirements hooks. Do not create
        # an extra isolated build closure or build a wheel to read these fields.
        _, _, _, issues, _, _, steps = pip_commands(commands)
        local = [step for step in steps if step['local_project']]
        if (issues or not local or any(not step['no_build_isolation']
                                      or step['no_use_pep517'] for step in local)
                or setup_script_invocations(commands, implicit=False)
                or not isinstance(data.get('project'), dict)):
            return None
        roots = ()
    elif backend in {'setuptools.build_meta', 'setuptools.build_meta:__legacy__'}:
        if ('build-backend' not in build and not any(
                _normalized_package_name(row.name) == 'setuptools' and _marker_active(row, target)
                for row in build_requirements)):
            return None
        roots = tuple(sorted({str(row) for row in build_requirements}))
        setup = get_file('setup.py')
        if setup:
            # Reuse the existing bounded evaluator, including recipe-specific
            # argv and pinned file reads.
            for argv in setup_script_invocations(commands):
                rows, issues = setup_static(setup, extras=extras, get_file=get_file,
                                            python_version=target.python_full_version,
                                            setup_argv=argv, declarative_only=True)
                if rows or issues:
                    return None
        cfg = get_file('setup.cfg')
        if cfg:
            parsed.read_string(cfg)
            if parsed.defaults():
                return None
            if any(parsed.has_option('options', field) for field in
                   ('setup_requires', 'dependency_links')):
                return None
    project = data.get('project')
    if project is not None:
        if (not isinstance(project, dict) or not isinstance(project.get('name'), str)
                or not isinstance(project.get('dynamic', []), list)
                or not all(isinstance(field, str) for field in project.get('dynamic', []))
                or {'dependencies', 'optional-dependencies', 'requires-python', 'name'}
                   & set(project.get('dynamic', []))
                or not isinstance(project.get('dependencies', []), list)
                or not isinstance(project.get('optional-dependencies', {}), dict)):
            return None
        if backend == 'mesonpy' and (set(project.get('dynamic', [])) - {'version'}
                or ('version' not in project and 'version' not in project.get('dynamic', []))
                or ('version' in project and 'version' in project.get('dynamic', []))):
            return None
        # A second dependency declaration is not part of this proof. Tool-only
        # setup.cfg files, however, do not compete with a PEP 621 project table.
        if (parsed.has_option('options', 'install_requires')
                or parsed.has_option('options', 'python_requires')
                or parsed.has_section('options.extras_require')):
            return None
        name = project['name']
        requires_python = project.get('requires-python')
        dependencies = project.get('dependencies', [])
        optional = project.get('optional-dependencies', {})
    else:
        if (not cfg or not parsed.has_option('metadata', 'name')
                or not parsed.has_option('options', 'install_requires')):
            return None
        name = parsed.get('metadata', 'name')
        requires_python = parsed.get('options', 'python_requires', fallback=None)
        def config_rows(section, key):
            return [line.strip() for line in parsed.get(section, key).splitlines()
                    if line.strip() and not line.lstrip().startswith('#')]
        dependencies = config_rows('options', 'install_requires')
        optional = ({group: config_rows('options.extras_require', group)
                     for group in parsed.options('options.extras_require')}
                    if parsed.has_section('options.extras_require') else {})
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name):
        return None
    Requirement, SpecifierSet, Version, _, _ = _packaging_symbols()
    if requires_python is not None:
        if not isinstance(requires_python, str):
            return None
        if not SpecifierSet(requires_python).contains(Version(target.python_full_version),
                                                      prereleases=True):
            raise RuntimeError('declared project Requires-Python rejects target')
    if (not all(isinstance(row, str) for row in dependencies)
            or not all(isinstance(group, str) and re.fullmatch(r'[A-Za-z0-9_.-]+', group)
                       and isinstance(rows, list) and all(isinstance(row, str) for row in rows)
                       for group, rows in optional.items())):
        return None
    # Reject conflicting normalized extra keys rather than combining distinct
    # declarations. File/attribute directives and invalid requirements are not
    # interpreted as dependency names.
    if any(row.lstrip().lower().startswith(('file:', 'attr:'))
           for row in itertools.chain(dependencies, *optional.values())):
        return None
    by_extra = {_normalized_package_name(group): rows for group, rows in optional.items()}
    if len(by_extra) != len(optional):
        return None
    selected = (set(by_extra) if '*' in extras else
                {_normalized_package_name(group) for group in extras})
    required = set(); remote = set()
    visited = set()
    def consume(rows, contexts):
        for row in rows:
            requirement = Requirement(normalize_legacy_source_requirement(row))
            if (requirement.marker is not None and not any(
                    requirement.marker.evaluate({**target.markers, 'extra': group})
                    for group in contexts)):
                continue
            if _normalized_package_name(requirement.name) == _normalized_package_name(name):
                if requirement.url or requirement.specifier:
                    # Resolving a versioned self-reference requires the actual
                    # version; a dynamic version must not be guessed.
                    return False
                selected.update(_normalized_package_name(group) for group in requirement.extras)
                continue
            requirement.marker = None
            if requirement.url:
                reference = vcs_reference(str(requirement))
                if reference is None:
                    return False
                remote.add(reference)
            else:
                required.add(str(requirement))
        return True
    try:
        while True:
            before = set(selected)
            if not consume(dependencies, {'', *selected}):
                return None
            while selected - visited:
                group = min(selected - visited)
                visited.add(group)
                if not consume(by_extra.get(group, []), {group}):
                    return None
            if selected == before:
                break
    except (ValueError, TypeError):
        return None
    return required, remote, roots


def setup_cfg_static(source, *, extras=()):
    """Read declarative setuptools requirements (no package execution)."""
    if not source: return set(), []
    parsed = configparser.ConfigParser(interpolation=None)
    try: parsed.read_string(source)
    except configparser.Error as exc: return set(), ['invalid setup.cfg: ' + str(exc)]
    specs = set()
    def add(section, key):
        for raw in parsed.get(section, key, fallback='').splitlines():
            value = raw.strip()
            if value and not value.startswith('#'): specs.add(value)
    add('options', 'install_requires')
    add('options', 'setup_requires')
    if parsed.has_section('options.extras_require'):
        for group in parsed.options('options.extras_require'):
            if group in extras or '*' in extras: add('options.extras_require', group)
    return specs, []


def setup_static(source, *, extras=(), get_file=None, python_version=None, setup_argv=None,
                 declarative_only=False):
    """Evaluate a bounded subset of setuptools metadata without executing it.

    The evaluator models setup.py as a script (``__name__ == '__main__'``),
    follows only statically-audited Python control/data flow, and virtualizes
    file reads through the pinned Git reader.  User functions are interpreted
    only through the same bounded statement/expression surface; arbitrary
    project code is never imported or executed.
    """
    import ast
    import copy
    import posixpath
    if not source: return set(), []
    try: tree = ast.parse(source)
    except SyntaxError: return set(), ['unparseable setup.py']

    unresolved = object()
    argv = tuple(setup_argv) if setup_argv is not None else ('setup.py','egg_info')
    if (not argv or argv[0] != 'setup.py' or
            not all(isinstance(item,str) and '\x00' not in item for item in argv)):
        return set(), ['invalid static setup.py invocation']
    env = {'__name__':'__main__','__file__':'setup.py'}
    setup_calls=[]
    control_issues=[]
    target_version = None
    if python_version is not None:
        match = re.fullmatch(r'(\d+)\.(\d+)(?:\.(\d+))?', str(python_version))
        if not match:
            return set(), ['invalid target Python version for setup.py: '+str(python_version)]
        target_version = tuple(int(x or 0) for x in match.groups())

    functions={node.name:node for node in tree.body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
    active_functions=set()
    imports={}
    for node in tree.body:
        if isinstance(node,ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name.split('.')[0]]=alias.name
        elif isinstance(node,ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name!='*':imports[alias.asname or alias.name]=node.module+'.'+alias.name

    def symbol(node):
        if isinstance(node,ast.Name):return imports.get(node.id,node.id)
        if isinstance(node,ast.Attribute):
            base=symbol(node.value)
            return None if base is None else base+'.'+node.attr
        return None

    def virtual_path(value):
        if not isinstance(value,str) or '\x00' in value or '\\' in value:
            raise ValueError('unsafe setup.py metadata path')
        # ``abspath(__file__)`` is deliberately virtualized to the pinned Git
        # checkout root; host absolute paths must never influence acquisition.
        normalized=posixpath.normpath(value)
        if normalized in ('','.'):return '.'
        if normalized.startswith('/') or normalized=='..' or normalized.startswith('../'):
            raise ValueError('unsafe setup.py metadata path')
        return normalized.removeprefix('./')

    def safe_path(name):
        name=virtual_path(name)
        if name=='.':raise ValueError('setup.py metadata path names a directory')
        if get_file is None:
            raise ValueError('setup.py file-backed metadata requires pinned source reader')
        value=get_file(name,required=True)
        if not isinstance(value,str):
            raise ValueError('setup.py metadata file is not text: '+name)
        return value

    class StaticReturn(BaseException):
        def __init__(self,value):self.value=value

    def evaluate(node, visiting=frozenset()):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bool, int, float, type(None))):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in visiting or node.id not in env or env[node.id] is unresolved:
                raise ValueError('unresolved setup.py name ' + node.id)
            return copy.deepcopy(env[node.id])
        if isinstance(node, ast.List):
            return [evaluate(item,visiting) for item in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(evaluate(item,visiting) for item in node.elts)
        if isinstance(node, ast.Set):
            return set(evaluate(item,visiting) for item in node.elts)
        if isinstance(node, ast.Dict):
            result={}
            for key,value in zip(node.keys,node.values):
                key_value=evaluate(key,visiting)
                if not isinstance(key_value,str):
                    raise ValueError('non-string setup.py mapping key')
                try:result[key_value]=evaluate(value,visiting)
                except (TypeError,ValueError,KeyError,IndexError):result[key_value]=unresolved
            return result
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return evaluate(node.left,visiting)+evaluate(node.right,visiting)
        if isinstance(node, ast.Attribute):
            name=symbol(node)
            if name in ('sys.version_info',):
                if target_version is None:
                    raise ValueError('target Python required for sys.version_info')
                return target_version
            if name in ('sys.argv',):return argv
        if isinstance(node, ast.Subscript):
            base=evaluate(node.value,visiting)
            index=evaluate(node.slice,visiting)
            return base[index]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op,ast.USub):
            value=evaluate(node.operand,visiting)
            if not isinstance(value,(int,float)): raise ValueError('non-numeric setup.py unary expression')
            return -value
        if isinstance(node, ast.IfExp):
            return evaluate(node.body if condition(node.test) else node.orelse,visiting)
        if isinstance(node,ast.ListComp):
            if len(node.generators)!=1 or node.generators[0].is_async or not isinstance(node.generators[0].target,ast.Name):
                raise ValueError('dynamic setup.py comprehension')
            generator=node.generators[0]
            values=evaluate(generator.iter,visiting)
            if not isinstance(values,(list,tuple,set)) or len(values)>4096:
                raise ValueError('dynamic setup.py comprehension')
            name=generator.target.id;had=name in env;previous=env.get(name)
            result=[]
            try:
                for value in values:
                    env[name]=copy.deepcopy(value)
                    if all(condition(item) for item in generator.ifs):result.append(evaluate(node.elt,visiting))
            finally:
                if had:env[name]=previous
                else:env.pop(name,None)
            return result
        if isinstance(node, ast.Call):
            callee=symbol(node.func)
            if isinstance(node.func,ast.Name) and node.func.id in functions:
                return call_function(functions[node.func.id],node.args,node.keywords)
            if callee in ('str','builtins.str') and len(node.args)==1 and not node.keywords:
                return str(evaluate(node.args[0],visiting))
            if callee in ('len','builtins.len') and len(node.args)==1 and not node.keywords:
                return len(evaluate(node.args[0],visiting))
            if callee in ('list','builtins.list','tuple','builtins.tuple','set','builtins.set') and len(node.args)<=1 and not node.keywords:
                value=[] if not node.args else evaluate(node.args[0],visiting)
                return {'list':list,'builtins.list':list,'tuple':tuple,'builtins.tuple':tuple,
                        'set':set,'builtins.set':set}[callee](value)
            if callee in ('pathlib.Path','Path') and len(node.args)==1 and not node.keywords:
                value=evaluate(node.args[0],visiting)
                return ('__pinned_path__',virtual_path(value))
            if callee in ('open','builtins.open','codecs.open','io.open'):
                if not node.args:raise ValueError('setup.py open path is absent')
                path=evaluate(node.args[0],visiting)
                if isinstance(path,tuple) and len(path)==2 and path[0]=='__pinned_path__':path=path[1]
                return ('__pinned_file__',virtual_path(path))
            if callee in ('os.path.join','posixpath.join') or callee=='join' and imports.get('join')=='os.path.join':
                parts=[evaluate(item,visiting) for item in node.args]
                if not all(isinstance(item,str) for item in parts):raise ValueError('dynamic setup.py path join')
                return virtual_path(posixpath.join(*parts))
            if callee in ('os.path.dirname','posixpath.dirname') or callee=='dirname' and imports.get('dirname')=='os.path.dirname':
                if len(node.args)!=1:raise ValueError('dynamic setup.py dirname')
                value=evaluate(node.args[0],visiting)
                if not isinstance(value,str):raise ValueError('dynamic setup.py dirname')
                return posixpath.dirname(value) or '.'
            if callee in ('os.path.abspath','posixpath.abspath') or callee=='abspath' and imports.get('abspath')=='os.path.abspath':
                if len(node.args)!=1:raise ValueError('dynamic setup.py abspath')
                value=evaluate(node.args[0],visiting)
                return virtual_path(value)
            if callee in ('pkg_resources.parse_requirements',):
                if len(node.args)!=1 or node.keywords:raise ValueError('dynamic parse_requirements invocation')
                value=evaluate(node.args[0],visiting)
                if isinstance(value,tuple) and len(value)==2 and value[0]=='__pinned_file__':value=safe_path(value[1])
                if not isinstance(value,str):raise ValueError('dynamic parse_requirements input')
                Requirement,_,_,_,_=_packaging_symbols();result=[]
                for raw in value.splitlines():
                    raw=raw.strip()
                    if not raw or raw.startswith('#'):continue
                    try:result.append(str(Requirement(raw)))
                    except Exception as exc:raise ValueError('invalid setup.py parsed requirement: '+raw) from exc
                return result
            if isinstance(node.func,ast.Attribute) and not node.keywords:
                owner=evaluate(node.func.value,visiting);method=node.func.attr
                if method=='open' and isinstance(owner,tuple) and len(owner)==2 and owner[0]=='__pinned_path__':
                    return ('__pinned_file__',owner[1])
                if method=='read_text' and isinstance(owner,tuple) and len(owner)==2 and owner[0]=='__pinned_path__':
                    if node.args: raise ValueError('setup.py read_text arguments are unsupported')
                    return safe_path(owner[1])
                if method=='read' and isinstance(owner,tuple) and len(owner)==2 and owner[0]=='__pinned_file__':
                    if node.args:raise ValueError('setup.py file read arguments are unsupported')
                    return safe_path(owner[1])
                if method=='readlines' and isinstance(owner,tuple) and len(owner)==2 and owner[0]=='__pinned_file__':
                    if node.args:raise ValueError('setup.py file readlines arguments are unsupported')
                    return safe_path(owner[1]).splitlines(keepends=True)
                if method=='strip' and isinstance(owner,str) and not node.args:return owner.strip()
                if method=='splitlines' and isinstance(owner,str) and not node.args:return owner.splitlines()
                if method=='startswith' and isinstance(owner,str) and len(node.args) in (1,2,3):
                    return owner.startswith(*(evaluate(item,visiting) for item in node.args))
                if method=='endswith' and isinstance(owner,str) and len(node.args) in (1,2,3):
                    return owner.endswith(*(evaluate(item,visiting) for item in node.args))
                if method=='intersection' and isinstance(owner,(set,list,tuple)) and len(node.args)==1:
                    return set(owner).intersection(evaluate(node.args[0],visiting))
            raise ValueError('dynamic setup.py metadata expression')
        raise ValueError('dynamic setup.py metadata expression')

    def condition(node):
        if isinstance(node,ast.Constant) and isinstance(node.value,bool): return node.value
        if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.Not): return not condition(node.operand)
        if isinstance(node,ast.BoolOp):
            values=[condition(v) for v in node.values]
            return all(values) if isinstance(node.op,ast.And) else any(values)
        if isinstance(node,ast.Compare) and len(node.ops)==len(node.comparators)==1:
            left=evaluate(node.left);right=evaluate(node.comparators[0]);op=node.ops[0]
            if isinstance(op,ast.Eq): return left==right
            if isinstance(op,ast.NotEq): return left!=right
            if isinstance(op,ast.Lt): return left<right
            if isinstance(op,ast.LtE): return left<=right
            if isinstance(op,ast.Gt): return left>right
            if isinstance(op,ast.GtE): return left>=right
            if isinstance(op,ast.Is): return left is right
            if isinstance(op,ast.IsNot): return left is not right
            if isinstance(op,ast.In): return left in right
            if isinstance(op,ast.NotIn): return left not in right
        value=evaluate(node)
        if isinstance(value,(bool,str,int,float,list,tuple,set,dict,type(None))):return bool(value)
        raise ValueError('dynamic setup.py condition')

    def merge_static_dependency_branches(node):
        """Accept an unknown condition only when both dependency outcomes are identical."""
        allowed = {'install_requires', 'setup_requires'}
        def assignments(statements):
            values = {}
            if not statements:return None
            for statement in statements:
                if (not isinstance(statement,ast.Assign) or len(statement.targets)!=1
                        or not isinstance(statement.targets[0],ast.Name)):
                    return None
                name=statement.targets[0].id
                if name not in allowed or name in values:return None
                try:requirements=evaluate(statement.value)
                except (TypeError,ValueError,KeyError,IndexError):return None
                if (not isinstance(requirements,(list,tuple))
                        or not all(isinstance(req,str) for req in requirements)):return None
                values[name]=requirements
            return values
        true_branch=assignments(node.body);false_branch=assignments(node.orelse)
        if true_branch is None or false_branch is None or true_branch!=false_branch:return False
        for name in true_branch:env[name]=list(true_branch[name])
        return True

    def bound_target(target,value):
        if isinstance(target,ast.Name):env[target.id]=copy.deepcopy(value);return True
        return False

    def assigned_names(node):
        names=set()
        for child in ast.walk(node):
            if isinstance(child,ast.Name) and isinstance(child.ctx,ast.Store):names.add(child.id)
            if (isinstance(child,ast.Call) and isinstance(child.func,ast.Attribute)
                    and isinstance(child.func.value,ast.Name) and child.func.attr in ('append','extend')):
                names.add(child.func.value.id)
        return names

    def is_setup_call(call):
        return isinstance(call,ast.Call) and symbol(call.func) in {
            'setup','setuptools.setup','distutils.core.setup',
        }

    def call_function(function,args,keywords):
        if function.name in active_functions:raise ValueError('recursive setup.py helper')
        if function.args.vararg or function.args.kwarg or function.args.kwonlyargs:
            raise ValueError('dynamic setup.py helper signature')
        positional=[evaluate(item) for item in args]
        named={kw.arg:evaluate(kw.value) for kw in keywords if kw.arg is not None}
        if any(kw.arg is None for kw in keywords):raise ValueError('dynamic setup.py helper arguments')
        params=[arg.arg for arg in function.args.args]
        required=len(params)-len(function.args.defaults)
        if len(positional)>len(params):raise ValueError('setup.py helper argument mismatch')
        values={}
        for index,value in enumerate(positional):values[params[index]]=value
        for name,value in named.items():
            if name not in params or name in values:raise ValueError('setup.py helper argument mismatch')
            values[name]=value
        defaults=dict(zip(params[required:],function.args.defaults))
        for name in params:
            if name not in values:
                if name not in defaults:raise ValueError('setup.py helper argument mismatch')
                values[name]=evaluate(defaults[name])
        saved=copy.deepcopy(env);active_functions.add(function.name)
        try:
            env.update(copy.deepcopy(values))
            try:
                for statement in function.body:apply_statement(statement,in_function=True)
            except StaticReturn as returned:
                return returned.value
            return None
        finally:
            env.clear();env.update(saved);active_functions.remove(function.name)

    def apply_statement(node, *, in_function=False):
        if isinstance(node,(ast.Import,ast.ImportFrom,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Pass)):
            return
        if isinstance(node,ast.Assign):
            try:value=evaluate(node.value)
            except (TypeError,ValueError,KeyError,IndexError):value=unresolved
            for target in node.targets:
                if isinstance(target,ast.Name):env[target.id]=copy.deepcopy(value)
            return
        if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.value is not None:
            try:env[node.target.id]=evaluate(node.value)
            except (TypeError,ValueError,KeyError,IndexError):env[node.target.id]=unresolved
            return
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
            call=node.value
            if is_setup_call(call):
                setup_calls.append((call,{key:unresolved if value is unresolved else copy.deepcopy(value) for key,value in env.items()}));return
            if isinstance(call.func,ast.Name) and call.func.id in functions:
                try:call_function(functions[call.func.id],call.args,call.keywords)
                except (TypeError,ValueError,KeyError,IndexError):
                    if any(is_setup_call(child) for child in ast.walk(functions[call.func.id])):
                        control_issues.append('setup.py setup helper cannot be resolved statically')
                return
            if (isinstance(call.func,ast.Attribute) and isinstance(call.func.value,ast.Name)
                    and call.func.attr in ('append','extend') and not call.keywords
                    and call.func.value.id in env and env[call.func.value.id] is not unresolved):
                if len(call.args)!=1:
                    env[call.func.value.id]=unresolved;return
                try:value=evaluate(call.args[0])
                except (TypeError,ValueError,KeyError,IndexError):env[call.func.value.id]=unresolved;return
                current=env.get(call.func.value.id,unresolved)
                if not isinstance(current,list):env[call.func.value.id]=unresolved;return
                if call.func.attr=='append':current.append(value)
                elif isinstance(value,(list,tuple)):current.extend(value)
                else:env[call.func.value.id]=unresolved
            return
        if isinstance(node,ast.If):
            try:selected=node.body if condition(node.test) else node.orelse
            except (TypeError,ValueError,KeyError,IndexError):
                if merge_static_dependency_branches(node):return
                if any(is_setup_call(child) for child in ast.walk(node)):
                    control_issues.append('setup.py invokes setup under an unresolved condition')
                for name in assigned_names(node):env[name]=unresolved
                return
            for child in selected:apply_statement(child,in_function=in_function)
            return
        if isinstance(node,(ast.With,ast.AsyncWith)):
            saved={}
            for item in node.items:
                if not isinstance(item.optional_vars,(ast.Name,type(None))):
                    for name in assigned_names(node):env[name]=unresolved
                    return
                if item.optional_vars is not None:
                    name=item.optional_vars.id;saved[name]=(name in env,env.get(name))
                    try:env[name]=evaluate(item.context_expr)
                    except (TypeError,ValueError,KeyError,IndexError):env[name]=unresolved
            try:
                for child in node.body:apply_statement(child,in_function=in_function)
            finally:
                for name,(had,value) in saved.items():
                    if had:env[name]=value
                    else:env.pop(name,None)
            return
        if isinstance(node,ast.For):
            try:values=evaluate(node.iter)
            except (TypeError,ValueError,KeyError,IndexError):
                for name in assigned_names(node):env[name]=unresolved
                return
            if not isinstance(values,(list,tuple,set)) or len(values)>4096 or not isinstance(node.target,ast.Name):
                for name in assigned_names(node):env[name]=unresolved
                return
            name=node.target.id;had=name in env;previous=env.get(name)
            try:
                for value in values:
                    env[name]=copy.deepcopy(value)
                    for child in node.body:apply_statement(child,in_function=in_function)
                for child in node.orelse:apply_statement(child,in_function=in_function)
            finally:
                if had:env[name]=previous
                else:env.pop(name,None)
            return
        if isinstance(node,ast.Try):
            # Both the normal path and every handler are possible without executing
            # project code.  Dependency sets are unioned later across reached setup().
            for child in node.body:apply_statement(child,in_function=in_function)
            for handler in node.handlers:
                for child in handler.body:apply_statement(child,in_function=in_function)
            for child in node.orelse:apply_statement(child,in_function=in_function)
            for child in node.finalbody:apply_statement(child,in_function=in_function)
            return
        if isinstance(node,ast.Return) and in_function:
            raise StaticReturn(None if node.value is None else evaluate(node.value))
        if isinstance(node,(ast.AugAssign,ast.Delete,ast.While,ast.AsyncFor,ast.Match)):
            for name in assigned_names(node):env[name]=unresolved
            if any(is_setup_call(child) for child in ast.walk(node)):
                control_issues.append('setup.py invokes setup through unsupported control flow')
            return

    for statement in tree.body:apply_statement(statement)

    deps,issues=set(),list(control_issues)
    if not setup_calls:issues.append('setup.py has no statically reached setup invocation')

    def fields_from_call(call):
        fields={kw.arg:kw.value for kw in call.keywords if kw.arg is not None}
        for kw in call.keywords:
            if kw.arg is not None:continue
            try:mapping=evaluate(kw.value)
            except (TypeError,ValueError,KeyError,IndexError) as exc:
                issues.append('setup.py computes **kwargs dynamically: '+str(exc));continue
            if not isinstance(mapping,dict):
                issues.append('setup.py **kwargs is not a mapping');continue
            for key,value in mapping.items():
                if key in fields:continue
                if value is unresolved:fields[key]=ast.Name(id='__unresolved_setup_kwarg__',ctx=ast.Load())
                else:
                    try:fields[key]=ast.parse(repr(value),mode='eval').body
                    except SyntaxError:fields[key]=ast.Name(id='__unresolved_setup_kwarg__',ctx=ast.Load())
        return fields
    for node,snapshot in setup_calls:
        saved=env;env=snapshot
        try:
            fields=fields_from_call(node)
            if declarative_only and (node.args or
                    {'install_requires', 'setup_requires', 'extras_require',
                     'python_requires', 'dependency_links', 'requires', 'requires_dist', 'name'} & fields.keys()):
                issues.append('setup.py supplies dependency metadata')
            for name in ('install_requires','setup_requires'):
                if name not in fields:continue
                try:values=evaluate(fields[name])
                except (TypeError,ValueError,KeyError,IndexError) as exc:
                    issues.append('setup.py computes '+name+' dynamically: '+str(exc));continue
                if isinstance(values,(list,tuple)) and all(isinstance(v,str) for v in values):deps.update(values)
                else:issues.append('setup.py unexpected '+name)
            if extras and 'extras_require' in fields:
                try:mapping=evaluate(fields['extras_require'])
                except (TypeError,ValueError,KeyError,IndexError) as exc:
                    issues.append('setup.py computes extras_require dynamically: '+str(exc));continue
                if not isinstance(mapping,dict):
                    issues.append('setup.py computes extras_require dynamically: extras_require is not a mapping');continue
                for group,values in mapping.items():
                    if group not in extras and '*' not in extras:continue
                    if isinstance(values,(list,tuple)) and all(isinstance(v,str) for v in values):deps.update(values)
                    else:issues.append('setup.py computes extras_require dynamically: dynamic setup.py extra '+str(group))
        finally:env=saved
    return deps,issues

def _setup_dependency_files(source, *, extras=()):
    """Find literal requirement files that feed setuptools dependency fields.

    The walk is generic data flow over module-level assignments, helper calls,
    ``with`` readers, and append/extend mutations.  It never executes project
    code and it only follows values reachable from dependency-bearing setup()
    arguments (including selected extras).
    """
    if not source:return set()
    try:tree=ast.parse(source)
    except SyntaxError:return set()
    assignments={};functions={};mutations=defaultdict(list);with_sources=defaultdict(list)
    def top_level_nodes(statements):
        for statement in statements:
            yield statement
            if isinstance(statement,(ast.With,ast.AsyncWith,ast.If,ast.For,ast.While,ast.Try)):
                for field in ('body','orelse','finalbody'):
                    children=getattr(statement,field,())
                    yield from top_level_nodes(children)
                for handler in getattr(statement,'handlers',()):
                    yield from top_level_nodes(handler.body)

    for node in top_level_nodes(tree.body):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            functions[node.name]=node
        elif isinstance(node,ast.Assign):
            for target in node.targets:
                if isinstance(target,ast.Name):assignments[target.id]=node.value
        elif isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.value is not None:
            assignments[node.target.id]=node.value
        elif (isinstance(node,ast.Expr) and isinstance(node.value,ast.Call)
              and isinstance(node.value.func,ast.Attribute)
              and isinstance(node.value.func.value,ast.Name)
              and node.value.func.attr in {'append','extend'}):
            mutations[node.value.func.value.id].append(node.value)
        elif isinstance(node,(ast.With,ast.AsyncWith)):
            assigned=set()
            for child in node.body:
                for descendant in ast.walk(child):
                    if isinstance(descendant,(ast.Assign,ast.AnnAssign)):
                        targets=descendant.targets if isinstance(descendant,ast.Assign) else [descendant.target]
                        assigned.update(target.id for target in targets if isinstance(target,ast.Name))
            for name in assigned:
                with_sources[name].extend(item.context_expr for item in node.items)
    requirement_path=re.compile(r'(?i)(?:^|/)[A-Za-z0-9_.-]*(?:requirements?|requires?)[A-Za-z0-9_.-]*\.txt\Z')

    def literal_path(value):
        if not isinstance(value,str) or not requirement_path.search(value):return None
        path=Path(value)
        if path.is_absolute() or '..' in path.parts or '\\' in value:return None
        return path.as_posix().removeprefix('./')

    def walk_function(function,names,funcs):
        found=set()
        for child in function.body:
            found.update(walk(child,names,funcs))
        return found

    def walk(node, names=frozenset(), funcs=frozenset()):
        found=set()
        if node is None:return found
        if isinstance(node,ast.Constant):
            path=literal_path(node.value)
            if path:found.add(path)
            return found
        if isinstance(node,ast.Name):
            if node.id in names:return found
            nested=names|{node.id}
            if node.id in assignments:found.update(walk(assignments[node.id],nested,funcs))
            for mutation in mutations.get(node.id,()):found.update(walk(mutation,nested,funcs))
            for context in with_sources.get(node.id,()):found.update(walk(context,nested,funcs))
            return found
        if isinstance(node,ast.Call):
            found.update(walk(node.func,names,funcs))
            for item in (*node.args,*(kw.value for kw in node.keywords)):
                found.update(walk(item,names,funcs))
            if isinstance(node.func,ast.Name) and node.func.id in functions and node.func.id not in funcs:
                found.update(walk_function(functions[node.func.id],names,funcs|{node.func.id}))
            return found
        if isinstance(node,ast.Dict):
            for key,value in zip(node.keys,node.values):
                key_value=key.value if isinstance(key,ast.Constant) else None
                if key_value in {'install_requires','setup_requires'}:
                    found.update(walk(value,names,funcs))
                elif key_value=='extras_require':
                    found.update(walk(value,names,funcs))
                elif isinstance(key_value,str) and (key_value in extras or '*' in extras):
                    found.update(walk(value,names,funcs))
            return found
        for child in ast.iter_child_nodes(node):found.update(walk(child,names,funcs))
        return found

    roots=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Call) and getattr(node.func,'id',None)=='setup':
            for kw in node.keywords:
                if kw.arg in {'install_requires','setup_requires'}:
                    roots.append(kw.value)
                elif kw.arg=='extras_require':
                    if isinstance(kw.value,ast.Dict):
                        for key,value in zip(kw.value.keys,kw.value.values):
                            group=key.value if isinstance(key,ast.Constant) else None
                            if isinstance(group,str) and (group in extras or '*' in extras):roots.append(value)
                    else:
                        roots.append(kw.value)
                elif kw.arg is None:
                    roots.append(kw.value)
        if isinstance(node,ast.Assign):
            for target in node.targets:
                if (isinstance(target,ast.Subscript) and isinstance(target.slice,ast.Constant)
                        and target.slice.value in {'install_requires','setup_requires'}):roots.append(node.value)
                if (isinstance(target,ast.Subscript) and isinstance(target.slice,ast.Constant)
                        and target.slice.value=='extras_require'):roots.append(node.value)
    found=set()
    for root in roots:found.update(walk(root))
    return found


def setup_requirements_from_sources(source, get_file, *, extras=(), python_version=None, setup_argv=None):
    """Resolve safe setuptools metadata and literal file-backed dependencies."""
    deps, issues = setup_static(source, extras=extras, get_file=get_file, python_version=python_version, setup_argv=setup_argv)
    vcs=set()
    if not source or get_file is None or not issues:
        return deps,vcs,issues
    files=_setup_dependency_files(source,extras=extras)
    if not files:
        return deps,vcs,issues
    parsed_any=False
    for name in sorted(files):
        try:data=get_file(name,required=True)
        except (OSError,RuntimeError,ValueError) as exc:
            return deps,vcs,[*issues,'unable to read dependency metadata '+name+': '+str(exc)]
        if not isinstance(data,str):
            return deps,vcs,[*issues,'dependency metadata is not text: '+name]
        try:normal,remote,limits=parse_requirements(data,name,get_file)
        except (OSError,RuntimeError,ValueError) as exc:
            return deps,vcs,[*issues,'invalid dependency metadata '+name+': '+str(exc)]
        if limits:
            return deps,vcs,[*issues,'constraints are not valid install metadata: '+name]
        deps.update(normal);vcs.update(remote);parsed_any=True
    if not parsed_any:
        return deps,vcs,issues
    # A literal filename is not proof that an arbitrary helper returns its
    # contents unchanged or that every unresolved field has been evaluated.
    # Retain diagnostics until the exact expression is statically understood.
    return deps,vcs,issues


def git_requirements(mirror, commit, *, python_version=None):
    """Combine all declarative metadata sources, including tool-only pyprojects."""
    get_file = lambda path, required=False: git_file(mirror, commit, path, required=required)
    specs, vcs, issues = set(), set(), []
    pyproject = get_file('pyproject.toml')
    if pyproject:
        try:
            deps, remote, errors = static_project(pyproject)
            specs.update(deps); vcs.update(remote); issues.extend(errors)
        except (ValueError, TypeError) as exc:
            issues.append('invalid VCS pyproject.toml: '+str(exc))
    cfg, errors = setup_cfg_static(get_file('setup.cfg'))
    specs.update(cfg); issues.extend(errors)
    source = get_file('setup.py')
    if source:
        deps, remote, errors = setup_requirements_from_sources(
            source, get_file, python_version=python_version)
        specs.update(deps); vcs.update(remote); issues.extend(errors)
    if not (pyproject or source or get_file('setup.cfg')):
        issues.append('VCS source lacks Python build metadata')
    return specs, vcs, issues


def shell_segments(line):
    """Split shell operators without confusing quoted words with syntax."""
    tokens=_quoted_shell_tokens(line)
    segments=[];current=[];previous=None
    for raw in tokens:
        if raw in (';','\n','&&','||','|','&','|&'):
            if current:segments.append((current,previous,raw));current=[]
            previous=raw
        else:
            parsed=shlex.split(raw,posix=True)
            if len(parsed)!=1:raise ValueError('unsupported compound shell word')
            current.append(parsed[0])
    if current:segments.append((current,previous,None))
    return segments


def setup_script_invocations(commands, *, implicit=True):
    """Derive setup.py argv identities from the pinned official install stream."""
    invocations=[];local_pip=False
    for line in commands:
        for tokens,_previous,_next in shell_segments(line):
            position=_literal_command_index(tokens)
            if position>=len(tokens):continue
            executable=Path(tokens[position]).name
            if (re.fullmatch(r'python(?:3(?:\.\d+)?)?',executable)
                    and position+1<len(tokens) and Path(tokens[position+1]).name=='setup.py'):
                invocations.append(tuple(['setup.py',*tokens[position+2:]]));continue
            pip_position=None
            if executable in ('pip','pip3') and position+1<len(tokens) and tokens[position+1]=='install':
                pip_position=position
            elif (re.fullmatch(r'python(?:3(?:\.\d+)?)?',executable)
                    and tokens[position+1:position+3]==['-m','pip']
                    and position+3<len(tokens) and tokens[position+3]=='install'):
                pip_position=position+2
            if pip_position is None:continue
            parts=tokens[pip_position+2:]
            for index,item in enumerate(parts):
                if item in ('.','./') or item.startswith('.['):local_pip=True
                if item in ('-e','--editable','-ve','-ev') and index+1<len(parts):
                    target=parts[index+1]
                    if target in ('.','./') or target.startswith('.['):local_pip=True
    if implicit and (local_pip or not invocations):invocations.append(('setup.py','egg_info'))
    return tuple(dict.fromkeys(invocations))


def _literal_command_index(tokens):
    position=0
    while position<len(tokens) and re.match(r'^[A-Za-z_][A-Za-z_0-9]*=',tokens[position]):position+=1
    if position<len(tokens) and tokens[position]=='sudo':
        position+=1
        if position<len(tokens) and tokens[position] in ('-n','--non-interactive'):position+=1
    return position


def pip_commands(commands, *, native_actions=False):
    """Parse ordered pip installs, preserving shell optionality and --no-deps."""
    specs, files, vcs, issues, local_extras, constraints, steps = set(), set(), set(), [], set(), set(), []
    for line in commands:
        try:
            segments=shell_segments(line)
        except (ValueError,RuntimeError):
            issues.append('unparseable shell command')
            continue
        for index,(tokens,previous,next_operator) in enumerate(segments):
            pip_index=None
            position=_literal_command_index(tokens)
            for pos in range(position,min(position+1,len(tokens))):
                token=tokens[pos]
                base=Path(token).name
                if base in ('pip','pip3') and pos+1 < len(tokens) and tokens[pos+1]=='install':
                    pip_index=pos
                    break
                if (base in ('python','python3') or re.fullmatch(r'python3\.\d+',base)) and pos+3 < len(tokens):
                    if tokens[pos+1:pos+3]==['-m','pip'] and tokens[pos+3]=='install':
                        pip_index=pos+2
                        break
            if pip_index is None:
                if native_actions and position < len(tokens):
                    executable = Path(tokens[position]).name
                    args = tokens[position+1:]
                    if (re.fullmatch(r'python(?:3(?:\.\d+)?)?', executable)
                            and len(args) >= 2 and Path(args[0]).name == 'setup.py'
                            and args[1] in ('develop', 'install')):
                        # This is a declared dependency request at the legacy
                        # install boundary, not a second unconditional install.
                        if not set(args[2:]) & {'--no-deps', '-N'}:
                            steps.append({'action': 'legacy-project', 'command': shlex.join(tokens[position:]),
                                          'optional': next_operator == '||' and index + 1 < len(segments)
                                          and segments[index+1][0] in (['true'], [':'])})
                    elif ((executable in ('pip', 'pip3') and args[:1] == ['uninstall'])
                          or (re.fullmatch(r'python(?:3(?:\.\d+)?)?', executable)
                              and args[:3] == ['-m', 'pip', 'uninstall'])):
                        operands = args[1:] if executable in ('pip', 'pip3') else args[3:]
                        names = [name for name in operands if name not in ('-y', '--yes')]
                        if not names or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) for name in names):
                            issues.append('unresolved pip uninstall operation')
                        else:
                            steps.append({'action': 'uninstall', 'names': sorted(set(names))})
                continue
            start = pip_index + 2
            parts=tokens[start:]
            optional = False
            if next_operator == '||' and index + 1 < len(segments):
                follower=segments[index+1][0]
                optional = follower in (['true'], [':'])
            ss, ff, vv, cc, ee = set(), set(), set(), set(), set()
            no_deps = False
            no_build_isolation = False
            no_use_pep517 = False
            local_project = False
            install_options = []
            i = 0
            while i < len(parts):
                arg = parts[i]
                if arg == '--no-deps':
                    no_deps = True; install_options.append(arg); i += 1; continue
                if arg in ('-r', '--requirement', '-c', '--constraint'):
                    if i + 1 >= len(parts): issues.append('pip requirements filename absent'); break
                    (cc if arg in ('-c', '--constraint') else ff).add(parts[i+1]); i += 2; continue
                if arg.startswith('-r') and len(arg) > 2: ff.add(arg[2:]); i += 1; continue
                if arg.startswith('-c') and len(arg) > 2 and not arg.startswith('-config'):
                    cc.add(arg[2:]); i += 1; continue
                if arg in ('-e', '--editable', '-ve', '-ev'):
                    if i + 1 >= len(parts): issues.append('editable dependency missing'); break
                    target = parts[i+1]
                    ref = vcs_reference(target)
                    if ref: vv.add(ref)
                    elif target in ('.', './') or re.fullmatch(r'\./?\[[^]\n]+\]', target):
                        local_project = True
                        if '[' in target:
                            match=re.findall(r'\[([^]]+)\]', target)
                            if match: ee.update(t.strip() for t in match[0].split(',') if t.strip())
                    else: issues.append('unknown editable target ' + target)
                    i += 2; continue
                if arg == '--no-build-isolation':
                    no_build_isolation = True; install_options.append(arg); i += 1; continue
                if arg == '--no-use-pep517':
                    no_use_pep517 = True; install_options.append(arg); i += 1; continue
                if arg in ('--upgrade',
                           '-U', '-q', '--quiet', '-v', '--verbose', '--prefer-binary',
                           '--no-warn-script-location', '--no-input'):
                    if arg in ('--upgrade', '-U', '--prefer-binary'):
                        install_options.append(arg)
                    i += 1; continue
                if arg in ('--config-settings', '--upgrade-strategy', '--index-url', '--extra-index-url'):
                    if i + 1 >= len(parts): issues.append('pip option value absent: '+arg); break
                    if arg in ('--index-url', '--extra-index-url'):
                        issues.append('untrusted custom package index: ' + arg)
                    else:
                        install_options.extend((arg, parts[i+1]))
                    i += 2; continue
                if arg.startswith(('-C', '--config-settings=')):
                    install_options.append(arg)
                    i += 1; continue
                if arg.startswith('-'):
                    issues.append('unresolved pip option ' + arg); break
                if arg in ('.', './') or re.fullmatch(r'\./?\[[^]\n]+\]', arg):
                    local_project = True
                    if '[' in arg:
                        ee.update(value.strip() for value in arg.split('[', 1)[1][:-1].split(',')
                                  if value.strip())
                    i += 1; continue
                if arg.startswith(('./', '../', '/')):
                    issues.append('local dependency requires its own source identity: ' + arg)
                    i += 1; continue
                ref = vcs_reference(arg)
                if ref: vv.add(ref)
                elif arg.startswith(('https://', 'http://')):
                    issues.append('unresolved remote pip target ' + arg)
                else: ss.add(arg)
                i += 1
            specs.update(ss); files.update(ff); vcs.update(vv)
            constraints.update(cc); local_extras.update(ee)
            command = shlex.join(tokens[pip_index-2 if pip_index>=2 and tokens[pip_index-2:pip_index]==['-m','pip'] else pip_index:])
            steps.append({'requirements': ss, 'files': ff, 'constraints': cc,
                           'vcs': vv, 'local_extras': ee, 'no_deps': no_deps,
                           'local_project': local_project,
                           'no_build_isolation': no_build_isolation,
                           'no_use_pep517': no_use_pep517,
                           'optional': optional, 'command': command})
            if native_actions:
                steps[-1].update(action='install', options=install_options)
    return specs, files, vcs, issues, local_extras, constraints, steps



def make_commands(text, target, *, visiting=None):
    visiting=set() if visiting is None else visiting
    if target in visiting:raise RuntimeError('recursive Make dependency')
    visiting.add(target)
    rows={};current=None
    for line in text.splitlines():
        m=re.match(r'^([A-Za-z0-9_.-]+)\s*:\s*([^#]*)(?:#.*)?$',line)
        if m:current=m.group(1);rows[current]=(m.group(2).split(),[])
        elif line.startswith('\t') and current:
            rows[current][1].append(line[1:].lstrip('@-+'))
        elif line and not line.startswith((' ', '#')):current=None
    if target not in rows:raise RuntimeError('Make target not defined: '+target)
    commands=[]
    for dependency in rows[target][0]:
        if dependency in rows:commands+=make_commands(text,dependency,visiting=visiting.copy())
    return commands+rows[target][1]


def github_repository(url):
    """Canonicalize the finite HTTPS GitHub repository URL forms accepted as inputs."""
    if not isinstance(url,str):
        raise ValueError('Git repository URL must be text')
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!='https' or parsed.netloc!='github.com' or parsed.query or parsed.fragment:
        raise ValueError('unsupported GitHub repository URL')
    repository=parsed.path.removeprefix('/').removesuffix('/')
    repository=repository.removesuffix('.git')
    if not REPO.fullmatch(repository):
        raise ValueError('unsupported GitHub repository path')
    return repository


def _git_submodule_entries(mirror, commit):
    """Read pinned gitlinks and their named HTTPS origins without executing project code.

    The names are necessary to override Git's submodule transport with the
    independently acquired, commit-verified local mirror.  Never trust
    .gitmodules to select a network destination during metadata evaluation.
    """
    from pathlib import PurePosixPath

    content = git_file(mirror, commit, '.gitmodules')
    if content is None:
        return ()
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(content)
    except configparser.Error as exc:
        raise RuntimeError('invalid pinned Git submodule configuration') from exc
    entries = []
    names, paths = set(), set()
    for section in parser.sections():
        match = re.fullmatch(r'submodule "([^"\x00-\x1f\x7f]+)"', section)
        if match is None:
            raise RuntimeError('unsupported pinned Git submodule section')
        name = match.group(1)
        path = parser.get(section, 'path', fallback='')
        url = parser.get(section, 'url', fallback='')
        normalized = PurePosixPath(path)
        if (not path or path.startswith('/') or '\\' in path
                or normalized.as_posix() != path
                or any(part in ('..', '.git') for part in normalized.parts)
                or not normalized.parts or any(ord(c) < 32 or ord(c) == 127 for c in path)
                or name in names or path in paths):
            raise RuntimeError('unsafe or ambiguous pinned Git submodule path/name')
        try:
            repository = github_repository(url)
        except (TypeError, ValueError) as exc:
            raise RuntimeError('unsupported Git submodule URL: ' + str(url)) from exc
        raw = invoke(['git', '--git-dir', mirror, 'ls-tree', commit, '--', path], capture=True).strip()
        expected = re.fullmatch(r'160000 commit ([0-9a-f]{40})\t(.+)', raw)
        if expected is None or expected.group(2) != path:
            raise RuntimeError('pinned Git submodule is not a matching gitlink: ' + path)
        names.add(name)
        paths.add(path)
        entries.append((name, path, repository, expected.group(1)))
    return tuple(sorted(entries, key=lambda entry: entry[1]))


def read_submodules(mirror, commit):
    """Preserve the existing public, direct-submodule tuple contract."""
    return [(path, repo, sha) for _name, path, repo, sha
            in _git_submodule_entries(mirror, commit)]


def _acquire_nested_submodules(stage, gitplan):
    """Acquire all transitive gitlinks and record their immutable identities.

    Level-order traversal batches independently pinned repositories while
    rejecting cycles, conflicts, and unbounded graphs.  No branch or implicit
    submodule URL is followed.
    """
    frontier = []
    identities = set()
    for root, plan in sorted(gitplan.items()):
        for path, value in sorted(plan['submodules'].items()):
            for commit in sorted(value['commits']):
                node = (value['repo'], commit)
                frontier.append((root, path, node, (node,)))
                identities.add(node)
    if len(identities) > MAX_VCS_CLOSURE:
        raise RuntimeError('pinned submodule graph exceeds its closure bound')
    seen = set()
    while frontier:
        required = defaultdict(set)
        following = []
        for root, prefix, node, ancestry in frontier:
            repo, commit = node
            visit = (root, prefix, repo, commit)
            if visit in seen:
                continue
            seen.add(visit)
            mirror = stage / 'git-extra' / (repo.replace('/', '_') + '.git')
            if mirror.is_symlink() or not mirror.is_dir():
                raise RuntimeError('pinned submodule mirror is missing or unsafe: ' + repo)
            for path, subrepo, sha in read_submodules(mirror, commit):
                child = (subrepo, sha)
                if child in ancestry:
                    raise RuntimeError('cyclic pinned Git submodule graph')
                full_path = prefix + '/' + path
                record = gitplan[root]['submodules'].setdefault(
                    full_path, {'repo': subrepo, 'commits': []})
                if record['repo'] != subrepo:
                    raise RuntimeError('nested submodule path changes repository identity: ' + full_path)
                if sha not in record['commits']:
                    record['commits'].append(sha)
                identities.add(child)
                if len(identities) > MAX_VCS_CLOSURE:
                    raise RuntimeError('pinned submodule graph exceeds its closure bound')
                required[subrepo].add(sha)
                following.append((root, full_path, child, (*ancestry, child)))
        if required:
            _acquire_git_mirrors(stage, required, label='git-extra')
        frontier = following


def _sed_basic_regex_to_python(pattern):
    """Translate the finite GNU sed BRE surface used by pinned recipes."""
    out=[];i=0
    while i<len(pattern):
        char=pattern[i]
        if char=='\\' and i+1<len(pattern):
            nxt=pattern[i+1]
            # BRE makes these operators special only when escaped.
            if nxt in '+?|(){}':out.append(nxt)
            else:out.append('\\'+nxt)
            i+=2;continue
        # In BRE these are literals unless escaped; Python treats them special.
        if char in '+?|(){}':out.append('\\'+char)
        else:out.append(char)
        i+=1
    return ''.join(out)


def _sed_substitution(expression, value, *, extended=False):
    """Apply bounded sed substitution/delete/insert forms used by pinned recipes."""
    if not expression:raise RuntimeError('empty dependency-file sed expression')
    if expression.startswith('s') and len(expression)>2:
        delimiter=expression[1]
        if delimiter.isalnum() or delimiter in {'\\','\n','\r'}:
            raise RuntimeError('unsupported sed substitution delimiter')
        parts=[];current=[];escaped=False
        for char in expression[2:]:
            if escaped:
                # Preserve the escape for regex/replacement semantics, except for
                # an escaped delimiter which only quotes the field separator.
                current.append(char if char==delimiter else '\\'+char);escaped=False;continue
            if char=='\\':escaped=True;continue
            if char==delimiter and len(parts)<2:
                parts.append(''.join(current));current=[];continue
            current.append(char)
        if escaped:current.append('\\')
        if len(parts)!=2:raise RuntimeError('unsupported sed substitution expression: '+expression)
        flags=''.join(current)
        if flags not in ('','g'):raise RuntimeError('unsupported sed substitution flags: '+flags)
        pattern=parts[0] if extended else _sed_basic_regex_to_python(parts[0])
        replacement=parts[1]
        def replace(match):
            out=[];index=0
            while index<len(replacement):
                char=replacement[index]
                if char=='&':out.append(match.group(0))
                elif char=='\\':
                    index+=1
                    if index==len(replacement):raise RuntimeError('incomplete sed replacement escape')
                    escaped=replacement[index]
                    if escaped.isdigit():out.append(match.group(int(escaped)) or '')
                    elif escaped in ('&','\\'):out.append(escaped)
                    elif escaped=='n':out.append('\n')
                    else:raise RuntimeError('unsupported sed replacement escape: '+escaped)
                else:out.append(char)
                index+=1
            return ''.join(out)
        try:
            output=[]
            for line in re.findall(r'[^\n]*\n|[^\n]+$', value):
                newline='\n' if line.endswith('\n') else ''
                content=line[:-1] if newline else line
                output.append(re.sub(pattern,replace,content,count=0 if flags=='g' else 1)+newline)
            return ''.join(output)
        except re.error as exc:raise RuntimeError('invalid sed dependency substitution') from exc
    delete=re.fullmatch(r'/((?:\\.|[^/])*)/d',expression)
    if delete:
        pattern=delete.group(1).replace('\\/','/')
        if not extended:pattern=_sed_basic_regex_to_python(pattern)
        try:return '\n'.join(line for line in value.split('\n') if re.search(pattern,line) is None)
        except re.error as exc:raise RuntimeError('invalid sed dependency deletion') from exc
    insert=re.fullmatch(r'1i(?:\\)?\s*(.*)',expression)
    if insert:return insert.group(1)+'\n'+value
    raise RuntimeError('unsupported dependency-file sed expression: '+expression)


def _quoted_shell_tokens(command):
    lexer=shlex.shlex(command,posix=False,punctuation_chars=';&|<>\n')
    lexer.whitespace=' \t\r'
    lexer.whitespace_split=True
    lexer.commenters=''
    try:return list(lexer)
    except ValueError as exc:raise RuntimeError('invalid shell quoting in dependency-file recipe') from exc


def _literal_shell_word(word):
    if word.startswith("'") and word.endswith("'"):
        return word[1:-1]
    if any(char in word for char in ('$', '`', '\\')):
        raise RuntimeError('dynamic echo content or shell word cannot be resolved statically')
    parts=shlex.split(word,posix=True)
    if len(parts)!=1:raise RuntimeError('unsupported compound shell word')
    return parts[0]


def literal_echo_appends(command):
    """Yield literal standalone echo appends, retaining quoted operator identity."""
    segment=[]
    for token in [*_quoted_shell_tokens(command),';']:
        if token not in {';','\n','&&','||','|','&','|&','{','}'}:
            segment.append(token);continue
        if len(segment)==4 and segment[0]=='echo' and segment[2]=='>>':
            yield _literal_shell_word(segment[1]),_literal_shell_word(segment[3])
        segment=[]


def _literal_dependency_file_guard(segment, normalized, exists):
    """Evaluate only literal file-existence tests for the dependency file in scope."""
    if not segment:return None
    try:words=[_literal_shell_word(word) for word in segment]
    except RuntimeError:return None
    candidate=None
    if len(words)==4 and words[0]=='[' and words[3]==']' and words[1] in ('-f','-e'):
        candidate=words[2]
    elif len(words)==3 and words[0]=='test' and words[1] in ('-f','-e'):
        candidate=words[2]
    if candidate is None:return None
    target=Path(candidate).as_posix().removeprefix('./')
    if target!=normalized:return None
    return bool(exists)


def transformed_source(repo, path, value, commands):
    """Interpret a finite literal edit surface in its original command order.

    Quoted command-looking strings never become executable edits. Literal
    existence guards for the exact dependency file are evaluated from the
    pinned Git snapshot; every other conditional remains fail-closed.
    No recipe or external source is executed by this interpreter.
    """
    del repo
    normalized=Path(path).as_posix().removeprefix('./')
    result=value
    def matches(word):
        return Path(_literal_shell_word(word)).as_posix().removeprefix('./')==normalized
    def conditional_allows(previous,guard):
        if previous in (None,';','\n'):return True
        if previous=='&&' and guard is not None:return guard
        if previous=='||' and guard is not None:return not guard
        raise RuntimeError('conditional dependency-file edit cannot be resolved statically')
    def apply(segment,previous,guard):
        nonlocal result
        if not segment:return
        if segment[0]=='sed':
            words=[_literal_shell_word(word) for word in segment]
            if not any(Path(word).as_posix().removeprefix('./')==normalized for word in words[1:]):return
            if not conditional_allows(previous,guard):return
            extended=len(words)>1 and words[1] in ('-E','--regexp-extended')
            offset=2 if extended else 1
            if len(words)!=offset+3 or words[offset]!='-i' or words[-1]!=normalized:
                raise RuntimeError('unsupported dependency-file sed invocation')
            if result is None:raise RuntimeError('sed dependency file does not exist')
            result=_sed_substitution(words[offset+1],result,extended=extended)
            return
        for index,word in enumerate(segment):
            if word not in ('>','>>') or index+1==len(segment) or not matches(segment[index+1]):continue
            if len(segment)!=4 or segment[0]!='echo' or index!=2:
                raise RuntimeError('unsupported dependency-file redirection')
            if not conditional_allows(previous,guard):return
            text=_literal_shell_word(segment[1])
            if text.startswith('-') or '\\' in text:
                raise RuntimeError('implementation-dependent echo semantics')
            if word=='>':result=text+'\n'
            else:result=(result or '')+text+'\n'
            return
    for command in commands:
        tokens=_quoted_shell_tokens(command);segment=[];previous=None;guard=None;index=0
        while index<len(tokens):
            token=tokens[index]
            if token=='{':
                current_guard=_literal_dependency_file_guard(segment,normalized,result is not None)
                apply(segment,previous,guard);segment=[];guard=current_guard
                try:end=tokens.index('}',index+1)
                except ValueError:raise RuntimeError('unclosed shell group')
                if end+2<len(tokens) and tokens[end+1] in ('>','>>') and matches(tokens[end+2]):
                    body=[_literal_shell_word(word) if word not in ('|','&&',';') else word
                          for word in tokens[index+1:end]]
                    expected=['tail','-n1',normalized,'|','grep','-q','.','&&','echo','',';']
                    if body!=expected or tokens[end+1]!='>>':
                        raise RuntimeError('unsupported dependency-file group redirection')
                    # Exact semantics of the bounded tail/grep/echo newline guard.
                    lines=(result or '').split('\n')
                    last=lines[-2] if result and result.endswith('\n') else lines[-1]
                    if last:result=(result or '')+'\n'
                    index=end+3;previous=';';guard=None;continue
                # A group with no outer redirection still requires control-flow
                # interpretation; do not silently apply an edit inside it.
                body=tokens[index+1:end]
                if any(word in ('sed','echo','printf','cat') for word in body):
                    if any(word.strip("\"'").removeprefix('./')==normalized for word in body):
                        raise RuntimeError('unsupported dependency-file shell group')
                index=end+1;previous=';';guard=None;continue
            if token in {';','\n','&&','||','|','&','|&'}:
                current_guard=_literal_dependency_file_guard(segment,normalized,result is not None)
                apply(segment,previous,guard);segment=[];guard=current_guard;previous=token
            else:segment.append(token)
            index+=1
        apply(segment,previous,guard)
    return result


def conda_yaml(script):
    for command in script:
        match=re.search(r"cat <<'([^']+)' > environment\.yml\n(.*?)\n\1(?:\n|$)",command,re.S)
        if match:return match.group(2)+'\n'
    return None


def conda_pip_split(content):
    lines=content.splitlines(keepends=True); out=[];pip=[];inside=False
    for line in lines:
        if re.match(r'^\s+- pip:\s*$',line):inside=True;continue
        if inside and re.match(r'^\s{4,}-\s*',line):pip.append(line.split('-',1)[1].strip());continue
        if inside and (not line.strip() or line.lstrip().startswith('#')):continue
        inside=False;out.append(line)
    return ''.join(out),pip


def _conda_python_minor(spec):
    """Return a Python major.minor only for an actual Conda package spec."""
    value=str(spec).strip()
    match=re.fullmatch(r'python(?:\s*[=<>!~]+\s*|\s+)(\d+\.\d+)(?:\.\d+|\.\*)?(?:[^\s]*)?',value,re.I)
    return match.group(1) if match else None


def _yaml_python_minor(content):
    if content is None:return None
    found=[]
    for line in content.splitlines():
        # Match a dependency item named exactly "python".  Names such as
        # meson-python must never be interpreted as interpreter constraints.
        match=re.match(r'^\s*-\s+python\s*(?:=|\s)\s*(\d+\.\d+)(?:\.\d+|\.\*)?(?:\s|#|$)',line,re.I)
        if match:found.append(match.group(1))
    if len(set(found))>1:
        raise RuntimeError('Conda YAML contains conflicting Python constraints')
    return found[-1] if found else None


def python_version(script):
    """Return the final Python minor from structured Conda recipe operations."""
    version=_yaml_python_minor(conda_yaml(script))
    direct=conda_direct_specs(script)
    if direct:
        direct_versions=[item for item in (_conda_python_minor(spec) for spec in direct) if item]
        if len(set(direct_versions))>1:
            raise RuntimeError('direct Conda create has conflicting Python constraints')
        if direct_versions:version=direct_versions[-1]
    for transaction in conda_post_install_specs(script):
        selected=[item for item in (_conda_python_minor(spec) for spec in transaction) if item]
        if len(set(selected))>1:
            raise RuntimeError('Conda install transaction has conflicting Python constraints')
        if selected:version=selected[-1]
    if version is None:
        raise RuntimeError('Conda environment has no Python constraint')
    return version


def conda_direct_specs(script):
    """Return literal package specs from a direct `conda create -n testbed ...`."""
    found=[]
    for command in script:
        try: segments=shell_segments(command)
        except ValueError: continue
        for tokens,_,_ in segments:
            if not tokens or Path(tokens[0]).name != 'conda' or len(tokens)<2 or tokens[1] != 'create':
                continue
            specs=[];i=2
            while i < len(tokens):
                token=tokens[i]
                if token in ('-n','--name','-p','--prefix'):
                    i += 2; continue
                if token in ('-y','--yes','-q','--quiet'):
                    i += 1; continue
                if token.startswith('-'):
                    raise RuntimeError('unsupported direct Conda create option: '+token)
                specs.append(token);i+=1
            if specs: found.append(specs)
    if len(found)>1: raise RuntimeError('multiple direct Conda create commands in one environment')
    return found[0] if found else None


def conda_post_install_specs(script):
    """Return package specs from literal post-create `conda install` transactions."""
    result=[]
    for command in script:
        try: segments=shell_segments(command)
        except ValueError: continue
        for tokens,_,_ in segments:
            pos=_literal_command_index(tokens)
            if pos+1>=len(tokens) or Path(tokens[pos]).name!='conda' or tokens[pos+1]!='install':continue
            specs=[];i=pos+2
            while i<len(tokens):
                token=tokens[i]
                if token in ('-n','--name','-p','--prefix'):
                    i+=2;continue
                if token in ('-y','--yes','-q','--quiet'):
                    i+=1;continue
                if token.startswith('-'):
                    raise RuntimeError('unsupported post-create Conda option: '+token)
                specs.append(token);i+=1
            if specs: result.append(specs)
    return result



def apt_recipe_operations(commands):
    """Extract install package names and upgrade intent from literal apt-get calls."""
    packages=set(); upgrades=[]
    for command in commands:
        try: segments=shell_segments(command)
        except ValueError:
            raise RuntimeError('unparseable APT shell command')
        for tokens,_,_ in segments:
            position=_literal_command_index(tokens)
            for pos in range(position,min(position+1,len(tokens))):
                token=tokens[pos]
                if Path(token).name not in ('apt-get', 'apt'):
                    continue
                i=pos+1
                while i<len(tokens) and tokens[i].startswith('-'):
                    # All task recipes use flag-only options before the verb.
                    if tokens[i] in ('-o','--option'):
                        if i+1>=len(tokens): raise RuntimeError('APT option value absent')
                        i+=2
                    else:i+=1
                if i>=len(tokens): raise RuntimeError('APT operation absent')
                verb=tokens[i];rest=tokens[i+1:]
                if verb=='install':
                    j=0
                    while j<len(rest):
                        value=rest[j]
                        if value in ('-o','--option'):
                            j+=2;continue
                        if value.startswith('-'):
                            j+=1;continue
                        if not re.fullmatch(r'[A-Za-z0-9+._:-]+',value):
                            raise RuntimeError('untrusted APT package token: '+value)
                        packages.add(value);j+=1
                elif verb in ('upgrade','dist-upgrade','full-upgrade'):
                    upgrades.append(verb)
                elif verb in ('update','clean','autoclean'):
                    pass
                else:
                    raise RuntimeError('unsupported apt-get operation: '+verb)
    return packages,upgrades


class Pool:
    def __init__(self, stage, *, sealed_links=None, knowledge_objects=None):
        self.knowledge_objects = None if knowledge_objects is None else Path(knowledge_objects)
        self.stage = Path(stage)
        self.sealed_links = sealed_links
        self.objects = self.stage / 'objects' / 'sha256'
        self.objects.mkdir(parents=True,exist_ok=True)
        self.links = {}
        self.provenance = {}
        self.issues = []
        # Per-attempt indexes are rebuilt from verified retained content.
        self.by_url = {}
        self.by_sri = {}
        self.retained_urls = {}
        self.sri_verified = set()
        self.verified_objects = set()  # SHA-256 verified at acquisition or recovery
        self._verified_signatures = {}
        # Pip closures run concurrently. Mutable provenance/CAS indexes remain
        # process-local and are protected independently from network transfer.
        self._state_lock = threading.RLock()
        # Retained pip version indexing must never hold the CAS/download lock
        # while walking checkpoint files or fsyncing a newly published plan.
        self._cached_version_lock = threading.RLock()
        self._download_locks = {}
        # One ephemeral pip HTTP cache for the whole worker. It is deliberately
        # outside the staged pool and therefore can never become a published
        # dependency. Cross-group artifact reuse itself is handled by the CAS.
        self._pip_cache_context = tempfile.TemporaryDirectory(prefix='swegym-pip-cache-')
        self.pip_cache = Path(self._pip_cache_context.name)

    @staticmethod
    def _object_signature(value):
        return (value.st_dev, value.st_ino, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns)

    def verify_object(self, sha):
        """Reuse a digest only while the verified file identity remains unchanged."""
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise RuntimeError('invalid CAS SHA-256 identity')
        with _bounded_lock(self._state_lock):
            target = self.objects / sha[:2] / sha
            if target.parent.is_symlink():raise RuntimeError('unsafe CAS directory')
            info = target.lstat()
            if not stat.S_ISREG(info.st_mode):raise RuntimeError('unsafe CAS object')
            current = self._object_signature(info)
            if self._verified_signatures.get(sha) != current:
                if digest(target) != sha:raise RuntimeError('CAS bytes fail SHA-256 verification: '+sha)
                if self._object_signature(target.lstat()) != current:
                    raise RuntimeError('CAS changed during verification')
                self._verified_signatures[sha] = current
            self.verified_objects.add(sha)
            return info.st_size

    def _link_object(self, sha, destination):
        source = self.objects / sha[:2] / sha
        if source.stat().st_uid == os.geteuid():
            os.link(source, destination)
            return
        if self.sealed_links is None:
            raise RuntimeError('sealed CAS alias requires its broker link service')
        request = {'sha256': sha, 'destination': Path(destination).relative_to(self.stage).as_posix()}
        response = self._cas_request(request)
        if response != {'ok': True}:
            raise RuntimeError('sealed CAS link refused: ' + repr(response))

    def _cas_request(self, request):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.settimeout(_operation_timeout())
            channel.connect(self.sealed_links)
            channel.sendall(json.dumps(request).encode()+b'\n')
            with channel.makefile('rb') as wire:
                return json.loads(wire.readline(8192))

    def _knowledge_object(self, sha):
        if self.knowledge_objects is None:
            return None
        path = self.knowledge_objects / sha[:2] / sha
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise RuntimeError('unsafe persistent acquisition object')
        return path

    def _remember_object(self, sha):
        target = self._knowledge_object(sha)
        if target is None:
            return
        source = self.objects / sha[:2] / sha
        if target.exists():
            if not target.is_file() or (not target.samefile(source) and digest(target) != sha):
                raise RuntimeError('persistent acquisition object differs: ' + sha)
            return
        if source.stat().st_uid != os.geteuid():
            # Broker-admitted immutable content already belongs to the global CAS.
            return
        with _registered_operation('retain completed acquisition object'):
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open('rb') as stream:
                os.fsync(stream.fileno())
            os.link(source, target)
            _sync_directory(target.parent)
            _sync_directory(target.parent.parent)
        self._verified_signatures[sha] = self._object_signature(source.lstat())

    def available(self, sha):
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise RuntimeError('invalid CAS SHA-256 identity')
        path = self.objects / sha[:2] / sha
        if path.exists() or path.is_symlink():
            self.verify_object(sha)
            return True
        if self.sealed_links is not None:
            with _registered_operation('verified shared CAS lookup'):
                response = self._cas_request({'lookup': sha})
            if response == {'available': True}:
                self.verify_object(sha)
                return True
            if response != {'available': False}:
                raise RuntimeError('verified CAS lookup refused: ' + repr(response))
        retained = self._knowledge_object(sha)
        if retained is None or not retained.exists():
            return False
        if not retained.is_file() or retained.stat().st_uid != os.geteuid() or digest(retained) != sha:
            raise RuntimeError('unadmitted persistent acquisition object: ' + sha)
        with _bounded_lock(self._state_lock), _registered_operation('link retained acquisition object'):
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                os.link(retained, path)
            self.verify_object(sha)
        return True

    def lookup_sri(self, candidates):
        with _bounded_lock(self._state_lock):
            cached = next((self.by_sri[token] for token in candidates if token in self.by_sri), None)
        if cached is not None or not candidates or self.sealed_links is None:
            return cached
        for algorithm, expected in candidates:
            with _registered_operation('verified shared CAS checksum lookup'):
                response = self._cas_request({'lookup_checksum': [algorithm, expected.hex()]})
            if response == {'available': False}:
                continue
            if (not isinstance(response, dict) or set(response) != {'available', 'sha256'}
                    or response['available'] is not True):
                raise RuntimeError('verified CAS checksum lookup refused: ' + repr(response))
            sha = response['sha256']
            self.verify_object(sha)
            with _bounded_lock(self._state_lock):
                previous = self.by_sri.setdefault((algorithm, expected), sha)
                if previous != sha:
                    raise RuntimeError('conflicting cached object checksum')
            return sha
        return None

    def link_verified_object(self, sha, destination):
        """Link a SHA-verified CAS object without racing another link's ctime.

        Creating/removing a hardlink changes the source inode's ctime even when
        its bytes and mtime are unchanged. Concurrent Conda/pip CAS links
        therefore share the same lock as verify_object; only a verified inode
        is linked.
        The exact post-link signature is recorded so future users do not hash
        large, unchanged archives again merely because their link count grew.
        """
        destination = Path(destination)
        with _bounded_lock(self._state_lock):
            self.verify_object(sha)
            source = self.objects / sha[:2] / sha
            if destination.is_symlink():
                raise RuntimeError('unsafe CAS hardlink destination')
            if destination.exists():
                if not destination.is_file() or not destination.samefile(source):
                    raise RuntimeError('CAS hardlink destination differs from verified object')
            else:
                with _registered_operation('verified CAS link'):
                    self._link_object(sha, destination)
            if not destination.is_file() or not destination.samefile(source):
                raise RuntimeError('CAS hardlink identity changed')
            self._verified_signatures[sha] = self._object_signature(source.lstat())
        return destination

    def reference(self, sha, category, identity, size):
        with _bounded_lock(self._state_lock):
            target = self.objects / sha[:2] / sha
            if self.verify_object(sha) != size:
                raise RuntimeError('missing/invalid content-addressed dependency')
            self._remember_object(sha)
            self.links.setdefault(sha, {'path': target.relative_to(self.stage).as_posix(),
                                        'size': size, 'sha256': sha})
            refs = self.provenance.setdefault(category, {}).setdefault(identity, [])
            if sha not in refs:
                refs.append(sha)
            if _POOL_PROGRESS is not None:
                _POOL_PROGRESS.artifact_verified(sha, size)
            return sha

    def put(self, path, category, identity, *, verified_sha=None, durable=False):
        """Register one immutable artifact with a content-addressed hardlink.

        A digest is computed here only for third-party tools' output. Direct
        downloads already supplied their SHA-256 during streaming.
        """
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('unsafe downloaded artifact: ' + str(path))
        sha = verified_sha if verified_sha is not None else digest(path)
        if not SHA.fullmatch(sha):
            raise RuntimeError('invalid artifact SHA-256')
        size = path.stat().st_size
        with _bounded_lock(self._state_lock):
            target = self.objects / sha[:2] / sha
            with _registered_operation('publish CAS object'):
                target.parent.mkdir(exist_ok=True)
                if not target.exists():
                    os.link(path, target)
                elif target.is_symlink() or not target.is_file() or target.stat().st_size != size:
                    raise RuntimeError('content-addressed pool collision/changed object')
                if durable:
                    _sync_directory(target.parent)
            self.verified_objects.add(sha)
            return self.reference(sha, category, identity, size)

    def coalesce_stage_file(self, path, sha):
        """Coalesce completed, disposable acquisition files immediately.

        Never use on writable Git refs, logs, or other mutable application state.
        The broker alone performs final verification and publishes ready/.
        """
        path = Path(path)
        with _bounded_lock(self._state_lock):
            self.verify_object(sha)
            target = self.objects / sha[:2] / sha
            if path.samefile(target):
                return
            import secrets
            temporary = path.parent / ('.pool-link-' + secrets.token_hex(16))
            self._link_object(sha, temporary)
            try:
                os.replace(temporary, path)
            finally:
                if temporary.exists():
                    temporary.unlink()
                # os.link/os.unlink change inode ctime but not verified bytes.
                self._verified_signatures[sha] = self._object_signature(target.lstat())

    def download(self, url, category, identity, *, sha=None, sri=None):
        """Serialize shared content identities, including aliases at different URLs."""
        if sha is not None and (not isinstance(sha, str) or not SHA.fullmatch(sha)):
            raise RuntimeError('invalid expected artifact SHA-256')
        identities = {('url', url)}
        if sha is not None:
            identities.add(('sha256', sha))
        identities.update((algorithm, value.hex()) for algorithm, value in (sri_parts(sri) or ()))
        with _bounded_lock(self._state_lock):
            locks = [self._download_locks.setdefault(key, _OwnedLock())
                     for key in sorted(identities)]
        with contextlib.ExitStack() as stack:
            for lock in locks:
                stack.enter_context(lock)
            return self._download_url_locked(url, category, identity, sha=sha, sri=sri)

    def _download_url_locked(self, url, category, identity, *, sha=None, sri=None):
        """Download once by SHA-256, SRI or URL, then share by reference.

        Trust a known digest before fetching bytes. If a URL is requested again
        under another task/recipe, record another reference instead of refetching.
        Distinct URLs with the same SRI share their existing content as well.
        """
        if sha is not None and not SHA.fullmatch(str(sha)):
            raise RuntimeError('invalid expected artifact SHA-256')
        sri_value = tuple(sri_parts(sri) or ())
        sha_available = sha is not None and self.available(sha)
        sri_cached = self.lookup_sri(sri_value) if not sha_available else None
        with _bounded_lock(self._state_lock):
            cached = None
            if sha_available:
                cached = sha
            elif sri_value:
                cached = sri_cached
                if cached is None:
                    prior = self.retained_urls.get(url)
                    if prior is not None and self.available(prior):
                        # Never trust a URL mapping alone across attempts.
                        candidate = self.objects/prior[:2]/prior
                        self.verify_object(prior)
                        try:
                            verify_sri(candidate, sri)
                        except RuntimeError:
                            pass
                        else:
                            cached = prior
            elif url in self.by_url:
                cached = self.by_url[url]
            # Even when the known digest is new, a previously fetched URL may exist.
            if cached is None:
                cached = self.by_url.get(url)
        if cached is not None:
            target = self.objects / cached[:2] / cached
            self.verify_object(cached)
            if sha is not None and cached != sha:
                raise RuntimeError('conflicting expected checksum for existing download URL/SRI')
            target = self.objects / cached[:2] / cached
            matched_sri = verify_sri(target, sri) if sri_value else ()
            with _bounded_lock(self._state_lock):
                self.verified_objects.add(cached)
                if sri_value:
                    self.sri_verified.update((cached, part) for part in matched_sri)
                self.by_url[url] = cached
                for part in matched_sri:
                    existing = self.by_sri.setdefault(part, cached)
                    if existing != cached:
                        raise RuntimeError('conflicting SRI artifact identity')
            return self.reference(cached, category, identity, target.stat().st_size)

        # Independent of task/category: one stable URL gets one acquisition path.
        raw = self.stage / 'downloads' / hashlib.sha256(url.encode()).hexdigest()
        raw.parent.mkdir(exist_ok=True)
        known_hashes = {}
        # A URL-based old download can be reused ONLY when an independent
        # pinned digest/SRI verifies it. Unpinned bytes are fetched anew.
        actual = None
        if raw.exists() or raw.is_symlink():
            if raw.is_symlink() or not raw.is_file():
                raise RuntimeError('unsafe retained URL download')
            if sha is not None or sri is not None:
                candidate = digest(raw)
                try:
                    if (sha is not None and sha != candidate):
                        raise ValueError('retained checksum mismatch')
                    if sri is not None: verify_sri(raw,sri)
                except (ValueError,RuntimeError):
                    # Keep an incomplete, pinned transfer for exact HTTP Range
                    # continuation. The full SHA/SRI is checked after completion.
                    pass
                else:
                    actual = candidate
            else:
                raw.unlink()
        if actual is None:
            actual = fetch(url, raw, sha=sha, sri=sri, integrity_digests=known_hashes)
        matched_sri = verify_sri(raw, sri) if sri_value else ()
        self.put(raw, category, identity, verified_sha=actual)
        self.coalesce_stage_file(raw, actual)
        with _bounded_lock(self._state_lock):
            self.by_url[url] = actual
            for algo, binary in [('sha256', bytes.fromhex(actual)), *known_hashes.items()]:
                token = (algo, binary)
                existing = self.by_sri.setdefault(token, actual)
                if existing != actual:
                    raise RuntimeError('conflicting content-addressed identity')
                self.sri_verified.add((actual, token))
            for part in matched_sri:
                existing = self.by_sri.setdefault(part, actual)
                if existing != actual:
                    raise RuntimeError('conflicting SRI artifact identity')
                self.sri_verified.add((actual, part))
        return actual

    def issue(self, where, description):
        self.issues.append(f'{where}: {description}')


# GPT_TRACE_SWEGYM_VERIFIED_RESUME_V1
# Copy a FAILED stage into a fresh candidate. Never modify the original.
def salvage_verified_stage(old, new, *, conda_artifacts=None, reuse_plans=True):
    old, new = Path(old), Path(new)
    if (old.resolve()==new.resolve() or new.resolve().is_relative_to(old.resolve())
            or old.resolve().is_relative_to(new.resolve())):
        raise RuntimeError('source and candidate recovery stages must be distinct')
    if old.is_symlink() or not old.is_dir() or new.is_symlink():
        raise RuntimeError('unsafe interrupted dependency pool')
    if not (old/'STAGING').is_file() or (old/'STAGING').is_symlink():
        raise RuntimeError('unidentified interrupted dependency pool')
    # Check all paths before copying, including files we do not plan to reuse.
    # A mount/symlink/device may not redirect the trusted downloader elsewhere.
    for directory, subdirs, files in os.walk(old, topdown=True, followlinks=False):
        parent = Path(directory)
        for name in list(subdirs):
            path = parent / name
            # Disposable native build scratch is never salvaged. An aborted
            # worker may leave symlinks inside its isolated Conda environment;
            # examining those unrelated paths would incorrectly reject the CAS.
            if parent == old and name.startswith(('.native-pip-', '.native-header-probe-')) and path.is_dir() and not path.is_symlink():
                subdirs.remove(name)
                continue
            if path.is_symlink() or path.is_mount() or not path.is_dir():
                raise RuntimeError('unsafe retained dependency entry: ' + str(path))
        for name in files:
            path = parent / name
            if path.is_symlink() or path.is_mount() or not path.is_file():
                raise RuntimeError('unsafe retained dependency entry: ' + str(path))
    old_cas=old/'objects'/'sha256'
    good={}
    verified_inodes = {}
    count=0
    if old_cas.is_dir():
        for obj in old_cas.glob('*/*'):
            sha=obj.name
            if (not SHA.fullmatch(sha) or obj.parent.name!=sha[:2]
                    or not obj.is_file()):
                raise RuntimeError('invalid retained CAS object path')
            signature = Pool._object_signature(obj.lstat())
            if digest(obj)!=sha:
                print('[pool] skipping corrupt retained CAS object '+sha,flush=True)
                continue
            if Pool._object_signature(obj.lstat()) != signature:
                raise RuntimeError('retained CAS changed during recovery')
            target=new/'objects'/'sha256'/sha[:2]/sha
            target.parent.mkdir(parents=True,exist_ok=True)
            if target.exists():
                if target.is_symlink() or not target.is_file():
                    raise RuntimeError('unsafe preseeded CAS')
                if Pool._object_signature(target.lstat()) != signature and digest(target) != sha:
                    raise RuntimeError('preseeded CAS differs from retained identity')
            elif obj.stat().st_uid == os.geteuid():
                os.link(obj,target)
            else:
                raise RuntimeError('root-owned retained CAS must be admitted by the broker before recovery')
            verified = Pool._object_signature(obj.lstat())
            if verified[:4] != signature[:4]:
                raise RuntimeError('retained CAS changed during linking')
            good[verified[:2]]=(sha,target)
            verified_inodes[verified[:2]] = verified
            count+=1
    # Old workers (before per-completion CAS registration) left SHA-verified
    # Conda downloads in downloads/ but never inserted them into objects/.
    # Hash these files against the CURRENT validated lock before reuse. Partial
    # transfers or archives from another lock are not copied.
    conda_artifacts={} if conda_artifacts is None else conda_artifacts
    conda_recovered=0
    downloads=old/'downloads'
    if downloads.is_dir():
        for raw in downloads.iterdir():
            match=re.fullmatch(r'conda-([0-9a-f]{64})',raw.name)
            if match is None or not raw.is_file():continue
            sha=match.group(1)
            if sha not in conda_artifacts:continue
            signature = Pool._object_signature(raw.lstat())
            if (good.get(signature[:2], (None,))[0] == sha
                    and verified_inodes.get(signature[:2]) == signature):
                continue  # This exact inode was already authenticated above.
            if digest(raw)!=sha:
                print('[pool] skipping incomplete retained Conda archive '+sha,flush=True)
                continue
            target=new/'objects'/'sha256'/sha[:2]/sha
            if not target.exists():
                target.parent.mkdir(parents=True,exist_ok=True)
                os.link(raw,target)
                descriptor=os.open(target.parent,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:os.fsync(descriptor)
                finally:os.close(descriptor)
                conda_recovered+=1
            good[(raw.stat().st_dev,raw.stat().st_ino)]=(sha,target)
    # pip's HTTP response cache is not a source of trusted dependency identities.
    # It is only a performance hint: pip revalidates HTTP caching headers, and
    # final artifacts still require SHA-256 from the native PyPI report. Copy
    # rather than hardlink because the new pip worker can update cache entries.
    old_cache = old / 'pip-http-cache'
    if old_cache.is_dir():
        new_cache = new / 'pip-http-cache'
        for candidate in sorted(old_cache.rglob('*')):
            if candidate.is_dir():
                continue
            if not candidate.is_file() or candidate.is_symlink():
                raise RuntimeError('unsafe persisted native pip cache entry')
            destination = new_cache / candidate.relative_to(old_cache)
            destination.parent.mkdir(parents=True, exist_ok=True)
            # HTTP cache bytes are not trusted artifacts. Their consumers
            # authenticate final package bytes independently. Copy once.
            before = Pool._object_signature(candidate.lstat())
            with _registered_operation('restore native HTTP cache entry'):
                shutil.copyfile(candidate, destination)
                if (Pool._object_signature(candidate.lstat()) != before
                        or destination.stat().st_size != before[2]):
                    raise RuntimeError('native pip cache changed during recovery')
        print('[pool] restored native pip HTTP response cache', flush=True)
    # Copy only interrupted transfers whose URLs are bound to the CURRENT
    # pinned Conda lock. They are explicitly untrusted until a completed HTTP
    # Range response and the final archive SHA-256 authenticate all bytes.
    if downloads.is_dir():
        known = {hashlib.sha256(item['url'].encode()).hexdigest(): sha
                 for sha, item in conda_artifacts.items()
                 if isinstance(item, dict) and isinstance(item.get('url'), str)}
        known.update({'conda-' + sha: sha for sha in conda_artifacts})
        for name, sha in sorted(known.items()):
            original = downloads / name
            target = new / 'downloads' / name
            if (not original.is_file() or original.is_symlink()
                    or original.stat().st_size == 0 or target.exists()
                    or (original.stat().st_dev, original.stat().st_ino) in good):
                continue
            with _registered_operation('restore interrupted HTTPS transfer'):
                shutil.copyfile(original, target)
                if original.stat().st_size != target.stat().st_size:
                    raise RuntimeError('interrupted transfer changed during recovery')
    # Git refs/packed objects can be mutated by a later fetch: COPY them, never
    # hardlink mutable Git objects to the failed stage. Interrupted transactions
    # leave *.lock files that must not become locks in the recovered candidate.
    # Retain every Git object and ref; mirror_commits verifies the pinned closure.
    def ignore_transient_git_locks(directory, names):
        ignored=set()
        for name in names:
            if not name.endswith('.lock'):
                continue
            path=Path(directory)/name
            mode=path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise RuntimeError('unsafe retained Git lock entry: '+str(path))
            if stat.S_ISREG(mode):
                ignored.add(name)
        return ignored
    for kind in ('git','git-extra'):
        source=old/kind
        if source.is_dir():
            shutil.copytree(source,new/kind,dirs_exist_ok=True,
                            copy_function=shutil.copy2,ignore=ignore_transient_git_locks)
    # Retain only files already hardlinked to a SHA-verified old CAS object.
    # Partial HTTP transfers, unconstrained downloads and pip scratch files
    # are deliberately excluded.
    for kind in ('downloads',):
        source=old/kind
        if not source.is_dir():continue
        for file in source.rglob('*'):
            if not file.is_file():continue
            identity=(file.stat().st_dev,file.stat().st_ino)
            if identity not in good:continue
            dest=new/kind/file.relative_to(source)
            dest.parent.mkdir(parents=True,exist_ok=True)
            if good[identity][1].stat().st_uid == os.geteuid():
                os.link(good[identity][1],dest)
    if reuse_plans:
        salvage_pip_plans(old, new, {value[0] for value in good.values()})

    # The verified objects above retain the archive bytes. Archive filenames
    # are transaction-local aliases, not identities: do not copy a previous
    # transaction's aliases into a newly resolved signed APT closure.
    print('[pool] verified resume: '+str(count)+' CAS artifacts, '+str(conda_recovered)+' legacy Conda archives and retained Git mirrors',flush=True)
    return {value[0] for value in good.values()}


def salvage_pip_plans(old, new, good_shas, *, native_inputs=None, available=None):
    """Import proven graphs and translate historical APT-dependent lookup keys."""
    old, new = Path(old), Path(new)
    for plan_path in sorted((old / 'metadata').glob('pip-plan-*.json')):
        if plan_path.is_symlink() or not plan_path.is_file() or plan_path.stat().st_size > 4 * 1024 * 1024:
            raise RuntimeError('unsafe retained Pip plan')
        key = plan_path.name[len('pip-plan-'):-len('.json')]
        try:
            dependencies = _read_pip_plan_tree(old, key, native_inputs=native_inputs, migrate=True)
        except (ValueError, KeyError, TypeError):
            # Incompatible old plan schemas or target evidence cannot authorize reuse.
            continue
        required = {row['sha256'] for plan in dependencies.values() for row in plan['packages']}
        if not all(sha in good_shas or available is not None and available(sha) for sha in sorted(required)):
            continue
        translated = {}
        for identity, plan in dependencies.items():
            current = _plan_group_key(plan)
            children = {translated[child][0]: translated[child][1] for child in plan.get('build_plans', {})}
            migrated = {**plan, 'build_plans': children,
                        'resolver_policy': {**plan['resolver_policy'],
                                            'runtime': _pip_runtime(plan['packages'], native_inputs, plan['target'])}}
            path = _pip_plan_path(new, current)
            if path.exists():
                existing = _read_pip_plan_tree(new, current, native_inputs=native_inputs)[current]
                if (set(_pip_plan_artifact_shas(existing, native_inputs=native_inputs))
                        != {row['sha256'] for row in plan['packages']}):
                    break
            else:
                write_new(path, json.dumps(migrated, sort_keys=True, separators=(',', ':')))
            translated[identity] = current, digest(path)


# GPT_TRACE_SWEGYM_CONDA_LOCK_V1
CONDA_LOCK_SCHEMA = 1
CONDA_LOCK_HOSTS = frozenset({'conda.anaconda.org', 'repo.anaconda.com'})


@functools.lru_cache(maxsize=1)
def _acquisition_workers():
    """Return the versioned I/O concurrency budget staged with the fetcher."""
    path=Path(__file__).resolve().parents[1]/'config/preparation.toml'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing staged preparation controls')
    try:
        with path.open('rb') as stream:payload=tomllib.load(stream)
    except (OSError,tomllib.TOMLDecodeError) as exc:
        raise RuntimeError('invalid staged preparation controls') from exc
    workers=(payload.get('acquisition') or {}).get('workers')
    if type(workers) is not int or workers<1:
        raise RuntimeError('invalid acquisition worker control')
    return workers


def _conda_progress_interval():
    path=Path(__file__).resolve().parents[1]/'config/preparation.toml'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing staged preparation controls')
    with path.open('rb') as stream:payload=tomllib.load(stream)
    seconds=(payload.get('acquisition') or {}).get('progress_interval_seconds')
    if type(seconds) is not int or seconds<1:
        raise RuntimeError('invalid acquisition progress interval')
    return seconds


def conda_recipe_fingerprint(script):
    return hashlib.sha256(json.dumps(script,sort_keys=True,separators=(',',':'),
        ensure_ascii=False).encode()).hexdigest()


def conda_expected_transaction_keys(env,script):
    post=conda_post_install_specs(script)
    if not post:return ['env-'+env]
    result=['env-'+env+'-base']
    for index in range(1,len(post)+1):
        result.append('env-'+env if index==len(post) else 'env-'+env+'-step'+str(index))
    return result


def _validate_conda_lock_url(url,name,version,build):
    parsed=urllib.parse.urlsplit(str(url))
    if (parsed.scheme!='https' or parsed.hostname not in CONDA_LOCK_HOSTS or parsed.username
            or parsed.password or parsed.query or parsed.fragment):
        raise RuntimeError('untrusted Conda lock URL: '+str(url))
    filename=Path(parsed.path).name
    expected=str(name)+'-'+str(version)+'-'+str(build)
    if filename not in (expected+'.conda',expected+'.tar.bz2'):
        raise RuntimeError('Conda lock package identity/URL mismatch: '+filename)
    return str(url)


def load_conda_lock(adapter,pins,contract):
    path=Path(adapter)/'conda-lock.json'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing pinned SWE-Gym Conda lock; run scripts/generate_swegym_conda_lock.py')
    raw=path.read_bytes();lock_sha=hashlib.sha256(raw).hexdigest()
    try:lock=json.loads(raw)
    except ValueError as exc:raise RuntimeError('invalid SWE-Gym Conda lock JSON') from exc
    platform=lock.get('platform') if isinstance(lock,dict) else None
    image_prefix=lock.get('image_prefix') if isinstance(lock,dict) else None
    if (not isinstance(lock,dict) or lock.get('schema')!=CONDA_LOCK_SCHEMA
            or lock.get('kind')!='swe-gym-lite-conda-image-lock'
            or not isinstance(platform,str) or re.fullmatch(r'[A-Za-z0-9_.-]+',platform) is None
            or lock.get('contract_sha256')!=pins.get('contract_sha256')
            or not isinstance(image_prefix,str)
            or re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.',image_prefix) is None):
        raise RuntimeError('SWE-Gym Conda lock header differs from pinned contract')
    artifacts=lock.get('artifacts');environments=lock.get('environments')
    if (not isinstance(artifacts,dict) or not artifacts or len(artifacts)>50000
            or not isinstance(environments,dict)
            or set(environments)!=set(contract.get('environments',{}))):
        raise RuntimeError('SWE-Gym Conda lock coverage differs')
    by_url={}
    checked={}
    for sha,item in artifacts.items():
        if not isinstance(sha,str) or not SHA.fullmatch(sha) or not isinstance(item,dict):
            raise RuntimeError('invalid Conda lock artifact identity')
        if item.get('sha256')!=sha:
            raise RuntimeError('Conda lock artifact key/SHA mismatch')
        name=item.get('name');version=item.get('version');build=item.get('build')
        if not all(isinstance(value,str) and value for value in (name,version,build)):
            raise RuntimeError('incomplete Conda lock package identity')
        subdir=item.get('subdir')
        if not isinstance(subdir,str) or re.fullmatch(r'[A-Za-z0-9_.-]+',subdir) is None:
            raise RuntimeError('unsupported Conda lock package subdir')
        url=_validate_conda_lock_url(item.get('url'),name,version,build)
        previous=by_url.setdefault(url,sha)
        if previous!=sha:raise RuntimeError('Conda lock URL maps to conflicting SHA-256 values')
        checked[sha]={'name':name,'version':version,'build':build,'url':url,'sha256':sha,
                      'channel':item.get('channel'),'subdir':item.get('subdir')}
    native_subdirs={item['subdir'] for item in checked.values() if item['subdir']!='noarch'}
    if len(native_subdirs)!=1:
        raise RuntimeError('Conda lock must have exactly one native target subdir')
    tasks_by_env=defaultdict(list)
    for logical,task in contract.get('tasks',{}).items():tasks_by_env[task.get('env_hash')].append(logical)
    referenced=set()
    normalized_envs={}
    for env,recipe in contract['environments'].items():
        row=environments.get(env)
        if not isinstance(row,dict):raise RuntimeError('invalid Conda lock environment '+env)
        candidates=sorted(tasks_by_env.get(env,[]))
        instance=row.get('instance_id')
        if instance not in candidates:
            raise RuntimeError('Conda lock environment references unrelated task image: '+env)
        expected_image=image_prefix+instance.replace('__','_s_')
        if row.get('image')!=expected_image or re.fullmatch(r'sha256:[0-9a-f]{64}',str(row.get('image_digest'))) is None:
            raise RuntimeError('invalid Conda lock image provenance: '+env)
        script=recipe.get('original_script')
        if row.get('recipe_sha256')!=conda_recipe_fingerprint(script):
            raise RuntimeError('Conda lock recipe fingerprint differs: '+env)
        expected_keys=conda_expected_transaction_keys(env,script)
        transactions=row.get('transactions')
        if not isinstance(transactions,list) or [x.get('key') if isinstance(x,dict) else None for x in transactions]!=expected_keys:
            raise RuntimeError('Conda lock transaction sequence differs: '+env)
        normalized=[]
        for transaction in transactions:
            python=transaction.get('python');packages=transaction.get('packages')
            if python not in PYTHONS or not isinstance(packages,list) or not packages or len(packages)!=len(set(packages)):
                raise RuntimeError('invalid Conda lock transaction: '+transaction.get('key','?'))
            names=set();solution=[]
            for sha in packages:
                if sha not in checked:raise RuntimeError('Conda lock transaction references unknown archive')
                item=checked[sha]
                if item['name'] in names:raise RuntimeError('duplicate package name in Conda lock transaction')
                names.add(item['name']);solution.append(item)
                referenced.add(sha)
            if conda_solution_python(solution)!=python:
                raise RuntimeError('Conda lock transaction Python metadata differs')
            normalized.append({'key':transaction['key'],'python':python,'packages':list(packages)})
        if normalized[-1]['python']!=python_version(script):
            raise RuntimeError('Conda lock final Python differs from contract: '+env)
        normalized_envs[env]={**row,'transactions':normalized}
    if referenced!=set(checked):raise RuntimeError('Conda lock has unreferenced archive records')
    return {**lock,'artifacts':checked,'environments':normalized_envs},lock_sha


class _CondaTransferProgress:
    """Thread-safe completed-artifact and real network-byte counters."""
    def __init__(self,total,reused,interval):
        self.lock=threading.Lock()
        self.total=total
        self.completed=reused
        self.failed=0
        self.active=0
        self.network_bytes=0
        self.started=time.monotonic()
        self.last_time=self.started
        self.last_bytes=0
        self.interval=interval

    def start(self):
        with self.lock:self.active+=1

    def bytes(self,count):
        with self.lock:self.network_bytes+=count

    def finish(self,success):
        with self.lock:
            self.active-=1
            if success:self.completed+=1
            else:self.failed+=1

    def report(self,*,force=False):
        with self.lock:
            now=time.monotonic()
            elapsed=now-self.last_time
            if not force and elapsed<self.interval:return
            rate=(self.network_bytes-self.last_bytes)/elapsed if elapsed>0 else 0
            total_rate=self.network_bytes/(now-self.started) if now>self.started else 0
            if _POOL_PROGRESS is not None:
                _pool_progress('Conda archives',self.completed,self.total,'verified',
                               f'{self.failed} failed, {self.active} active')
            else:
                print(f'[pool] Conda progress: {self.completed}/{self.total} verified, '
                      f'{self.failed} failed, {self.active} active, '
                      f'{self.network_bytes/1048576:.1f} MiB transferred, '
                      f'{rate/1048576:.2f} MiB/s interval, '
                      f'{total_rate/1048576:.2f} MiB/s average',flush=True)
            self.last_time=now
            self.last_bytes=self.network_bytes


def _begin_download_phase(pool, phase, volume, **kwargs):
    _POOL_PROGRESS.begin_artifact_phase(phase,volume,**kwargs)
    if getattr(pool,'download_budget',None) is not None and all(row['size'] is not None for row in volume.values()):
        remaining = sum(row['size']-row['retained_bytes'] for row in volume.values() if not row['cached'])
        pool.download_budget(remaining)


def _archive_content_length(url):
    """Read only headers; never transfer an archive to discover its length."""
    _validate_https_endpoint(url)
    def measure():
        request = urllib.request.Request(url, method='HEAD', headers={'Accept-Encoding': 'identity'})
        try:
            with _open_https(request, timeout=_operation_timeout()) as response:
                _validate_https_endpoint(response.url)
                length = response.headers.get('Content-Length', '')
                if response.status != 200:
                    raise RuntimeError('unexpected archive measurement HTTP status: '+url)
                if not length.isdigit() or response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
                    return None
                return int(length)
        except urllib.error.HTTPError as exc:
            if exc.code not in (405,501):
                raise
            exc.close()
            return None
    return _network_retry('archive size '+url, measure)


def _registry_archive_content_length(url):
    """Measure the registry representation from a single-byte range header."""
    host = _validate_https_endpoint(url, 'registry.npmjs.org').hostname
    def measure():
        request = urllib.request.Request(url, method='GET', headers={
            'Accept-Encoding': 'identity', 'Range': 'bytes=0-0'})
        with _open_https(request, timeout=_operation_timeout(), expected_host=host) as response:
            _validate_https_endpoint(response.url, host)
            if response.status != 206:
                raise RuntimeError('registry archive did not honor size probe range: ' + url)
            match = re.fullmatch(r'bytes 0-0/([0-9]+)', response.headers.get('Content-Range', ''))
            length = response.headers.get('Content-Length')
            if (match is None or int(match.group(1)) < 1
                    or (length is not None and (not length.isascii() or not length.isdecimal()
                                                or int(length) != 1))
                    or response.headers.get('Content-Encoding', 'identity').lower() != 'identity'):
                raise RuntimeError('registry archive lacks exact length: ' + url)
            return int(match.group(1))
    return _network_retry('registry archive size ' + url, measure)


def _sha_archive_plan(pool, entries, phase, *, measured=None):
    """Resolve sizes in parallel from verified CAS or immutable URL headers."""
    if not entries:
        return {}
    _pool_progress(phase+' size discovery',0,len(entries),'archives')
    def measure(item):
        sha, (url, raw) = item
        cached = pool.available(sha)
        size = (pool.verify_object(sha) if cached else measured[sha]['size'] if measured is not None
                else _archive_content_length(url))
        if measured is not None and measured[sha]['size'] is not None and measured[sha]['size'] != size:
            raise RuntimeError('verified archive differs from previously measured size: '+url)
        prior = getattr(pool,'resume_from',None)
        if not cached and not raw.exists() and prior is not None:
            previous=prior/'downloads'/raw.name
            if previous.is_symlink():
                raise RuntimeError('unsafe retained archive')
            if previous.is_file() and previous.stat().st_size>0 and (size is None or previous.stat().st_size<=size):
                with _registered_operation('restore pinned archive prefix'):
                    shutil.copyfile(previous,raw)
                    if raw.stat().st_size!=previous.stat().st_size:
                        raise RuntimeError('retained archive changed during copy')
        retained = raw.stat().st_size if not cached and raw.is_file() else 0
        if raw.is_symlink() or retained<0 or size is not None and retained>size:
            raise RuntimeError('invalid retained archive length: '+url)
        return sha, {'size': size, 'cached': cached, 'retained_bytes': retained}
    result = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(_acquisition_workers(),len(entries))) as executor:
        futures = [executor.submit(measure,item) for item in sorted(entries.items())]
        for future in _bounded_completed(futures):
            sha, row = _shared_future_result(future)
            result[sha] = row
            if _POOL_PROGRESS is not None and row['size'] is not None:
                with _POOL_PROGRESS.lock:
                    _POOL_PROGRESS._volume_record(sha,row['size'],row['size'] if row['cached'] else row['retained_bytes'])
            _pool_progress(phase+' size discovery',len(result),len(entries),'archives')
    return result


def _locked_conda_volume(pool, entries):
    path=pool.stage/'metadata'/'conda-volume.json'
    source=getattr(pool,'resume_from',None)
    urls={sha:url for sha,(url,_) in entries.items()}
    measured=None
    if source is not None:
        prior=source/'metadata'/path.name
        if prior.is_file() and not prior.is_symlink():
            previous=json.loads(prior.read_bytes())
            if previous.get('urls')==urls:
                sizes=previous['sizes']
                if set(sizes)!=set(entries) or any(size is not None and (type(size) is not int or size<0) for size in sizes.values()):
                    raise RuntimeError('invalid retained Conda size manifest')
                measured={sha:{'size':size} for sha,size in sizes.items()}
    volume=_sha_archive_plan(pool,entries,'Conda archives',measured=measured)
    write_new(path,json.dumps({'urls':urls,'sizes':{sha:row['size'] for sha,row in volume.items()}},sort_keys=True,separators=(',',':')))
    return volume


def _acquire_conda_archives(pool, artifacts, references, *, category, volume=None):
    """Durably admit immutable historical archive bytes before using them."""
    missing=[sha for sha in sorted(references) if not pool.available(sha)]
    print('[pool] Conda archives: ' + str(len(references)) + ' unique archives for ' + category, flush=True)
    if _POOL_PROGRESS is not None:
        if volume is None:
            entries = {sha: (artifacts[sha]['url'],pool.stage/'downloads'/('conda-'+sha)) for sha in references}
            volume = _sha_archive_plan(pool, entries, 'Conda archives',measured=getattr(pool,'conda_volume',None))
        if set(volume) != set(references) or {sha for sha, row in volume.items() if not row['cached']} != set(missing):
            raise RuntimeError('Conda archive acquisition differs from measured population')
        _begin_download_phase(pool,'Conda archives',volume)
    progress=_CondaTransferProgress(len(references),len(references)-len(missing),
                                    _conda_progress_interval())
    progress.report(force=True)
    def transfer(sha):
        progress.start()
        try:
            raw=pool.stage/'downloads'/('conda-'+sha)
            actual=fetch(artifacts[sha]['url'],raw,sha=sha,on_block=progress.bytes)
            if actual!=sha:raise RuntimeError('Conda lock download identity changed')
            # Registration MUST precede raw.unlink() and completion accounting.
            # No other download needs to succeed for these bytes to be reusable.
            pool.put(raw,category,sorted(references[sha])[0],verified_sha=sha,durable=True)
            raw.unlink()
        except BaseException:
            progress.finish(False)
            raise
        progress.finish(True)
        return sha
    if missing:
        workers=min(_acquisition_workers(),len(missing))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers,
                                                   thread_name_prefix='conda-lock') as executor:
            pending={executor.submit(transfer,sha) for sha in missing}
            first_error=None
            while pending:
                finished,pending=concurrent.futures.wait(
                    pending,timeout=progress.interval,return_when=concurrent.futures.FIRST_COMPLETED)
                for future in finished:
                    if future.cancelled():continue
                    try:_shared_future_result(future)
                    except BaseException as exc:
                        if first_error is None:first_error=exc
                if first_error is not None:
                    for future in pending:future.cancel()
                progress.report()
            progress.report(force=True)
            if first_error is not None:raise first_error
    else:
        progress.report(force=True)
    # Only provenance bookkeeping remains; every archive is already in verified
    # CAS and is reusable even if a later stage of the fetch fails.
    for sha in sorted(references):
        item=artifacts[sha]
        for identity in sorted(references[sha]):
            pool.download(item['url'],category,identity,sha=sha)


def acquire_locked_conda(pool,lock):
    """Download and DURABLY publish each verified Conda artifact immediately."""
    artifacts=lock['artifacts'];references=defaultdict(set)
    for env,row in lock['environments'].items():
        for transaction in row['transactions']:
            for sha in transaction['packages']:references[sha].add(transaction['key'])
    _acquire_conda_archives(pool, artifacts, references, category='conda')
    plans={};base_python={}
    for env,row in sorted(lock['environments'].items()):
        keys=[]
        for transaction in row['transactions']:
            key=transaction['key'];keys.append(key)
            solution=[artifacts[sha] for sha in transaction['packages']]
            write_new(pool.stage/'metadata'/('conda-'+key+'.json'),
                      json.dumps(solution,sort_keys=True,separators=(',',':')))
        plans[env]=keys;base_python[env]=row['transactions'][0]['python']
    return plans,base_python


def discover_locked_conda(pool, lock):
    """Record selected immutable Conda inputs without downloading their bodies."""
    artifacts = lock['artifacts']
    references = defaultdict(set)
    plans, base_python = {}, {}
    for env, row in sorted(lock['environments'].items()):
        keys = []
        for transaction in row['transactions']:
            key = transaction['key']
            keys.append(key)
            solution = [artifacts[sha] for sha in transaction['packages']]
            write_new(pool.stage / 'metadata' / ('conda-' + key + '.json'), _planned_json(solution))
            for sha in transaction['packages']:
                references[sha].add(key)
        plans[env] = keys
        base_python[env] = row['transactions'][0]['python']
    entries = {sha: (artifacts[sha]['url'], pool.stage / 'downloads' / ('conda-' + sha))
               for sha in references}
    # HEAD requests measure absent archives. Only previously acquired bytes
    # are admitted into the physical discovery inventory.
    volume = _sha_archive_plan(pool, entries, 'Conda plan')
    planned = {}
    for sha, row in sorted(volume.items()):
        size = row['size']
        if type(size) is not int or size < 0:
            raise RuntimeError('Conda archive lacks a verified size: ' + sha)
        url = artifacts[sha]['url']
        planned[sha] = {'size': size, 'url': url, 'transactions': sorted(references[sha])}
        if row['cached']:
            for key in sorted(references[sha]):
                pool.reference(sha, 'conda', key, size)
            if pool.by_url.setdefault(url, sha) != sha:
                raise RuntimeError('conflicting Conda archive origin')
    pool._planned_conda = planned
    write_new(pool.stage / 'metadata/conda-acquisition.json', _planned_json(planned))
    return plans, base_python


def project_conda_inventory(inventory, planned):
    """Expand measured Conda inputs into the prospective acquisition inventory."""
    objects = dict(inventory['objects'])
    files = {row['path']: row for row in inventory['files']}
    origins = dict(inventory['url_index'])
    provenance = {category: dict(entries) for category, entries in inventory['provenance'].items()}
    transactions = {}
    for sha, record in sorted(planned.items()):
        if (not SHA.fullmatch(sha) or set(record) != {'size', 'url', 'transactions'}
                or type(record['size']) is not int or record['size'] < 0
                or not record['transactions'] or len(set(record['transactions'])) != len(record['transactions'])):
            raise RuntimeError('invalid discovered Conda archive identity')
        _validate_https_endpoint(record['url'])
        path = f'objects/sha256/{sha[:2]}/{sha}'
        row = {'path': path, 'size': record['size'], 'sha256': sha}
        if objects.setdefault(sha, row) != row or files.setdefault(path, row) != row:
            raise RuntimeError('Conda archive differs from discovery inventory')
        if origins.setdefault(record['url'], sha) != sha:
            raise RuntimeError('conflicting Conda archive origin')
        for key in record['transactions']:
            transactions.setdefault(key, []).append(sha)
    for key, shas in provenance.get('conda', {}).items():
        if not set(shas) <= set(transactions.get(key, ())):
            raise RuntimeError('acquired Conda archive is outside discovered transactions')
    provenance['conda'] = transactions
    return {**inventory, 'objects': objects, 'files': [row for _, row in sorted(files.items())],
            'url_index': origins, 'provenance': provenance}


def project_bootstrap_inventory(inventory, record):
    policy = tomllib.loads((Path(__file__).resolve().parents[1] / 'config/preparation.toml').read_text())['bootstrap']
    if (set(record) != {'sha256', 'url', 'size'}
            or record['sha256'] != policy['miniconda_sha256']
            or record['url'] != 'https://repo.anaconda.com/miniconda/' + policy['miniconda_archive']
            or type(record['size']) is not int or record['size'] < 0):
        raise RuntimeError('Miniconda discovery identity differs from pinned bootstrap')
    sha = record['sha256']
    path = f'objects/sha256/{sha[:2]}/{sha}'
    entry = {'path': path, 'sha256': sha, 'size': record['size']}
    objects = dict(inventory['objects'])
    files = {row['path']: row for row in inventory['files']}
    origins = dict(inventory['url_index'])
    provenance = {category: dict(groups) for category, groups in inventory['provenance'].items()}
    if (objects.setdefault(sha, entry) != entry or files.setdefault(path, entry) != entry
            or origins.setdefault(record['url'], sha) != sha
            or provenance.setdefault('bootstrap', {}).setdefault('miniconda-installer', [sha]) != [sha]):
        raise RuntimeError('Miniconda acquisition identity differs from retained inventory')
    return {**inventory, 'objects': objects, 'files': [row for _, row in sorted(files.items())],
            'url_index': origins, 'provenance': provenance}


def conda_solution_python(resolved):
    """Return the major.minor Python actually selected by one Conda transaction."""
    rows=[row for row in resolved if _normalized_package_name(row.get('name',''))=='python']
    if len(rows)!=1:raise RuntimeError('Conda solution does not contain exactly one Python package')
    match=re.match(r'^(\d+)\.(\d+)',str(rows[0].get('version','')))
    if not match:raise RuntimeError('Conda solution has invalid Python version')
    return match.group(1)+'.'+match.group(2)


def conda_solution_full_python(resolved):
    """Return the exact locked Python patch release for one transaction."""
    rows=[row for row in resolved if _normalized_package_name(row.get('name',''))=='python']
    if len(rows)!=1 or not re.fullmatch(r'\d+\.\d+\.\d+',str(rows[0].get('version',''))):
        raise RuntimeError('Conda solution does not contain one full Python version')
    return str(rows[0]['version'])


def _target_debian_architecture():
    architecture=_golden_target().architecture
    mapping={'x86_64':'amd64','aarch64':'arm64'}
    try:return mapping[architecture]
    except KeyError as exc:raise RuntimeError('unsupported golden architecture for Debian packages: '+architecture) from exc


@functools.lru_cache(maxsize=1)
def _apt_download_module():
    path = Path(__file__).resolve().parents[1] / 'infra/workstation/image/apt_downloads.py'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing versioned APT download supervisor')
    spec = importlib.util.spec_from_file_location('verified_apt_downloads', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def _apt_progress_observation(progress, *, cadence, limit):
    if progress is None:
        yield
        return
    stopped = threading.Event()
    errors = []

    def sample():
        with _registered_operation('APT archive progress observation', limit=limit):
            progress()

    def monitor():
        try:
            while not stopped.wait(cadence):
                sample()
        except BaseException as exc:
            errors.append(exc)

    sample()
    thread = threading.Thread(target=monitor, name='apt-archive-progress', daemon=True)
    thread.start()
    failure = None
    try:
        yield
    except BaseException as exc:
        failure = exc
        raise
    finally:
        stopped.set()
        thread.join(timeout=limit)
        if thread.is_alive():
            error = TimeoutError('APT progress observation did not terminate')
        else:
            error = errors[0] if errors else None
        if error is not None:
            if failure is not None:
                failure.add_note('APT progress observation failed: ' + repr(error))
            else:
                raise error
    sample()


def _run_apt_downloads(arguments, *, progress=None):
    limit = _operation_timeout()
    cadence = _conda_progress_interval()
    with _apt_progress_observation(progress, cadence=cadence, limit=limit):
        _apt_download_module().run_downloads(
            arguments, limit=limit, cadence=cadence, observe=_registered_operation,
            terminate=lambda process: _stop_native_process_group(process, cleanup_limit=limit, cadence=cadence),
        )


def _apt_simulate(opts, packages):
    command = ['apt-get', *opts, '--simulate', '--reinstall', '-y', '--no-remove',
               'install', *sorted(packages)]
    with _registered_operation('APT dependency simulation'):
        result = subprocess.run(command, capture_output=True, text=True,
                                env={**os.environ, 'LC_ALL': 'C'}, timeout=_operation_timeout())
    output = result.stdout + '\n' + result.stderr
    if result.returncode:
        error = subprocess.CalledProcessError(result.returncode, command, output=output)
        error.add_note(output)
        print('[pool] APT simulation diagnostic:\n' + output, file=sys.stderr, flush=True)
        raise error
    if ('The following packages will be DOWNGRADED:' in output
            or any(line.startswith(('Remv ', 'Purg ')) for line in output.splitlines())):
        raise RuntimeError('APT resolution would downgrade or remove installed packages')
    plan = {}
    for line in output.splitlines():
        if not line.startswith('Inst '):
            continue
        match = re.match(r'^Inst ([A-Za-z0-9+._:-]+)(?: \[([^\]]+)\])? \(([^ ]+) ', line)
        if match is None:
            raise RuntimeError('unrecognized APT installation plan: ' + line)
        name, old, version = match.groups()
        if name in plan:
            raise RuntimeError('duplicate package in APT installation plan: ' + name)
        if old and old != version:
            with _registered_operation('APT version comparison'):
                comparison = subprocess.run(['dpkg', '--compare-versions', version, 'lt', old],
                                            timeout=_operation_timeout(), check=False)
            if comparison.returncode not in (0, 1):
                raise RuntimeError('invalid APT package version comparison: ' + name)
            if comparison.returncode == 0:
                raise RuntimeError('APT resolution would downgrade ' + name)
        plan[name] = version
    return plan


def _apt_missing_roots(opts, packages):
    if not packages:
        return set()
    names = {name.split(':')[0]: name for name in packages}
    if len(names) != len(packages):
        raise RuntimeError('ambiguous APT root architecture')
    with _registered_operation('APT root candidate availability'):
        output = subprocess.check_output(['apt-cache', *opts, 'policy', *sorted(packages)],
            env={**os.environ, 'LC_ALL': 'C'}, text=True, timeout=_operation_timeout())
    current = None
    seen = set()
    candidates = {}
    for line in output.splitlines():
        if line and not line[0].isspace():
            if not line.endswith(':') or line[:-1].split(':')[0] not in names:
                raise RuntimeError('unexpected APT candidate policy: ' + line)
            current = line[:-1].split(':')[0]
            if current in seen:
                raise RuntimeError('duplicate APT candidate policy: ' + current)
            seen.add(current)
        elif line.strip().startswith('Candidate:'):
            if current is None or current in candidates:
                raise RuntimeError('ambiguous APT candidate policy')
            candidate = line.strip().partition(':')[2].strip()
            if not candidate:
                raise RuntimeError('empty APT candidate version')
            candidates[current] = candidate
    if seen != candidates.keys():
        raise RuntimeError('incomplete APT candidate policy')
    return {name for base, name in names.items() if candidates.get(base) in (None, '(none)')}


def _apt_historical_policy():
    path = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing versioned APT source policy')
    with path.open('rb') as stream:
        rows = tomllib.load(stream)['apt_historical']['sources']
    if not isinstance(rows, list) or not rows:
        raise RuntimeError('no configured historical APT repositories')
    return rows


@functools.lru_cache(maxsize=1)
def _apt_metadata_module():
    spec = importlib.util.spec_from_file_location('apt_metadata', Path(__file__).with_name('apt_metadata.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _apt_metadata_cache(pool):
    if not hasattr(pool, '_apt_metadata'):
        root = getattr(pool, 'apt_knowledge', None)
        if root is None:
            raise RuntimeError('persistent APT knowledge is not configured')
        def materialize(sha, destination):
            if not pool.available(sha):
                raise RuntimeError('signed APT metadata absent from acquisition corpus: ' + sha)
            pool.link_verified_object(sha, destination)
        pool._apt_metadata = _apt_metadata_module().AptMetadata(
            root, objects=pool.knowledge_objects, retained=pool.apt_metadata_sources,
            timeout=_operation_timeout(), cadence=_conda_progress_interval(), release_limit=MAX_SOURCE,
            authenticate=lambda ring, path, fingerprint: _native_discovery_command([
                sys.executable, '-I', '-B', _native_requirements_module().__file__,
                'signed-release', ring, path, fingerprint]).decode('utf-8'),
            fetch=fetch, operation=_registered_operation,
            terminate=lambda process: _stop_native_process_group(process, cleanup_limit=_operation_timeout(),
                                                                cadence=_conda_progress_interval()),
            materialize=materialize)
    return pool._apt_metadata


def _apt_signing_ring(pool, ring, key_url, fingerprint, identity, *, exact_primary):
    def validate(path):
        imported = invoke(['gpg', '--show-keys', '--with-colons', path], capture=True)
        if exact_primary:
            primary, waiting = [], False
            for line in imported.splitlines():
                fields = line.split(':')
                if fields[0] == 'pub':
                    waiting = True
                elif fields[0] == 'fpr' and waiting:
                    primary.append(fields[9])
                    waiting = False
            valid = primary == [fingerprint]
        else:
            valid = fingerprint in [row.split(':')[9] for row in imported.splitlines() if row.startswith('fpr:')]
        if not valid:
            raise RuntimeError('APT signing key fingerprint differs: ' + identity)

    def acquire(destination):
        sha = pool.download(key_url, 'apt', identity)
        key = pool.objects / sha[:2] / sha
        validate(key)
        with destination.open('xb') as output:
            subprocess.run(['gpg', '--dearmor'], input=key.read_bytes(), stdout=output,
                           check=True, timeout=_operation_timeout())

    _apt_metadata_cache(pool).keyring(ring, url=key_url, fingerprint=fingerprint,
                                      validate=validate, acquire=acquire)
    # Keyring bytes are themselves a retained artifact; reuse does not require
    # a new network request for the original armored representation.
    pool.put(ring, 'apt', identity, durable=True)


def _prepare_signed_apt_indexes(pool, apt, uri, suite, components, architecture, ring, fingerprint):
    _apt_metadata_cache(pool).prepare(apt/'lists', uri=uri, suite=suite, components=components,
                                      architecture=architecture, ring=ring, fingerprint=fingerprint)


def _apt_historical_sources(pool, apt, architecture):
    sources, pins, identities = [], [], []
    for row in _apt_historical_policy():
        if not isinstance(row, dict) or set(row) != {'uri', 'suite', 'components', 'key_url', 'fingerprint'}:
            raise RuntimeError('invalid historical APT source policy')
        uri, suite, components, key_url, fingerprint = (row[key] for key in
            ('uri', 'suite', 'components', 'key_url', 'fingerprint'))
        _validate_https_endpoint(uri)
        _validate_https_endpoint(key_url)
        if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', suite)
                or not isinstance(components, list) or not components
                or any(not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', value)
                       for value in components)
                or not re.fullmatch(r'[A-F0-9]{40}', fingerprint)
                or suite in identities):
            raise RuntimeError('invalid or duplicate historical APT repository identity')
        ring = apt / ('historical-' + suite + '.gpg')
        _apt_signing_ring(pool, ring, key_url, fingerprint, 'historical-signing-key:' + suite,
                          exact_primary=True)
        _prepare_signed_apt_indexes(pool, apt, uri, suite, components, architecture, ring, fingerprint)
        sources.append('deb [arch=' + architecture + ' signed-by=' + str(ring) + ',' + fingerprint
                       + '] ' + uri + ' ' + suite + ' ' + ' '.join(components) + '\n')
        # A priority below the installed (100) and native (500) candidates
        # admits missing dependencies without making Debian an upgrade source.
        pins.append('Package: *\nPin: release n=' + suite + '\nPin-Priority: 1\n\n')
        identities.append(suite)
    return ''.join(sources), ''.join(pins), identities


def _reuse_signed_apt_artifact(pool, sha, size, destination, *, archive_name=None):
    destination = Path(destination)
    if not SHA.fullmatch(str(sha)) or type(size) is not int or size < 0:
        raise RuntimeError('invalid signed APT artifact identity')
    if archive_name is not None and (not isinstance(archive_name, str) or not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb', archive_name)):
        raise RuntimeError('invalid signed APT archive name')
    current = pool.objects/sha[:2]/sha
    if destination.is_symlink() or any(parent.is_symlink() for parent in destination.parents):
        raise RuntimeError('unsafe signed APT cache destination')
    if destination.is_file():
        if destination.stat().st_size != size or digest(destination) != sha:
            raise RuntimeError('signed APT cache destination differs: '+str(destination))
        return True
    if pool.available(sha) and destination == current:
        if pool.verify_object(sha) != size:
            raise RuntimeError('signed APT CAS object size differs: '+sha)
        return True
    retained = getattr(pool, 'apt_reuse_sources', ())
    donor = getattr(pool, 'apt_repair_source', None)
    # A current or retained CAS name is already a SHA-256 identity. A historical
    # apt archive filename is not, and may legitimately belong to another plan.
    candidates = [(current, True, True)]
    if archive_name is not None:
        candidates.append((pool.stage/'apt'/'retained'/sha/archive_name, True, True))
    for stage in retained:
        candidates.append((stage/'objects'/'sha256'/sha[:2]/sha, True, True))
        if archive_name is not None:
            candidates.append((stage/'apt'/'archives'/archive_name, False, False))
            candidates.append((stage/'apt'/'retained'/sha/archive_name, True, True))
    if donor is not None:
        candidates.append((donor/'objects'/'sha256'/sha[:2]/sha, True, False))
    for source, content_addressed, same_account in candidates:
        if source == destination:
            continue
        if source.is_symlink() or any(parent.is_symlink() for parent in source.parents):
            raise RuntimeError('unsafe retained signed APT artifact: '+str(source))
        if not source.exists():
            continue
        if not source.is_file():
            raise RuntimeError('non-file retained signed APT artifact: '+str(source))
        if source == current:
            actual_size = pool.verify_object(sha)
            matches = actual_size == size
        else:
            matches = source.stat().st_size == size and digest(source) == sha
        if not matches:
            if content_addressed:
                raise RuntimeError('retained signed APT CAS object differs: '+sha)
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        with _registered_operation('reuse signed APT artifact'):
            if destination == current and same_account:
                os.link(source, destination)
            elif (archive_name is not None and destination == pool.stage/'apt'/'archives'/archive_name
                  and source == current and source.stat().st_uid == 0 and not source.stat().st_mode & 0o222):
                # The download account can replace an archive directory entry,
                # while the sealed store inode remains read-only to APT.
                pool.link_verified_object(sha, destination)
            else:
                shutil.copyfile(source, destination)
        if destination.stat().st_size != size or digest(destination) != sha:
            raise RuntimeError('reused signed APT artifact differs: '+sha)
        return True
    return False


def _apt_archive_volume(pool, opts, packages, apt):
    measurement_cache=apt/'measurement-archives'
    measurement_cache.mkdir(exist_ok=True)
    command=['apt-get',*opts,'-o','Dir::Cache::Archives='+str(measurement_cache),
             '-o','Acquire::ForceHash=SHA256','--print-uris',
             '--download-only','--reinstall','-y','--no-remove','install',*sorted(packages)]
    with _registered_operation('APT signed archive volume'):
        output=subprocess.check_output(command,text=True,env={**os.environ,'LC_ALL':'C'},timeout=_operation_timeout())
    volume, filenames = {}, {}
    for line in output.splitlines():
        if not line.startswith("'"):
            continue
        parts=shlex.split(line)
        if (len(parts)!=4 or not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb',parts[1])
                or not parts[2].isdigit() or not re.fullmatch(r'SHA256:[0-9a-f]{64}',parts[3])):
            raise RuntimeError('invalid signed APT archive measurement: '+line)
        url,name,length,checksum=parts
        _validate_https_endpoint(url)
        sha,size=checksum.split(':',1)[1],int(length)
        if name in filenames or sha in volume:
            raise RuntimeError('duplicate signed APT archive measurement: '+name)
        filenames[name]=sha
        partial=apt/'archives'/'partial'/name
        retained=partial.stat().st_size if partial.is_file() else 0
        if partial.is_symlink() or not 0 <= retained <= size:
            raise RuntimeError('invalid retained APT archive length: '+name)
        # Measure against an empty archive cache so even retained bytes must
        # match the signed current SHA-256 before they may be reused.
        destination=apt/'archives'/name
        if destination.is_symlink():raise RuntimeError('unsafe retained APT archive')
        if destination.exists():
            if destination.stat().st_size==size and digest(destination)==sha:
                retained=size
            else:
                prior=apt/'retained'/digest(destination)
                prior.mkdir(parents=True,exist_ok=True)
                destination.rename(prior/name)
        if retained != size and _reuse_signed_apt_artifact(pool, sha, size, destination, archive_name=name):
            retained = size
        volume[sha]={'size':size,'cached':False,'retained_bytes':retained}
    if _POOL_PROGRESS is not None:
        _begin_download_phase(pool,'APT archives',volume)
    elif getattr(pool,'download_budget',None) is not None:
        pool.download_budget(sum(row['size']-row['retained_bytes'] for row in volume.values()))
    return filenames


def _observe_apt_archives(apt, filenames):
    with _POOL_PROGRESS.lock:
        for name,sha in filenames.items():
            final=apt/'archives'/name
            partial=apt/'archives'/'partial'/name
            try:
                size=final.stat().st_size
            except FileNotFoundError:
                try:
                    size=partial.stat().st_size
                except FileNotFoundError:
                    size=0
            current,total=_POOL_PROGRESS.phase_artifacts[sha]
            if not 0 <= size <= total:
                raise RuntimeError('APT archive size exceeds signed index: '+name)
            _POOL_PROGRESS.phase_current += size-current
            _POOL_PROGRESS.phase_artifacts[sha][0]=size
            _POOL_PROGRESS._volume_record(sha,total,size)
        _POOL_PROGRESS._emit()


def _apt_offline_options(opts, lists):
    # Override complete APT assignments without dropping their preceding -o.
    return [*opts, '-o', 'Dir::State::Lists='+str(lists),
            '-o', 'Dir::Etc::sourcelist=/dev/null']


def _verify_golden_dpkg_inventory(directory, inventory):
    # Use the exact query that produced the sealed golden manifest, including
    # residual package records and multiple architectures, not a synthetic status.
    with _registered_operation('verify golden dpkg status'):
        result=subprocess.check_output(['dpkg-query','--admindir='+str(directory),'-W',
            '-f=${Package} ${Version}\n'],timeout=_operation_timeout())
    if not inventory or sorted(result.splitlines())!=sorted(inventory.splitlines()):
        raise RuntimeError('golden dpkg status differs from authenticated package inventory')


@functools.lru_cache(maxsize=1)
def _native_requirements_module():
    spec = importlib.util.spec_from_file_location('native_requirements', Path(__file__).with_name('native_requirements.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _declared_apt_roots(adapter, pins, environments):
    base = _native_requirements_module().upstream_base_packages(
        adapter/'upstream/dockerfiles.py', pins['upstream_files']['dockerfiles.py'], apt_recipe_operations)
    direct = set()
    for logical, recipe in sorted(environments.items()):
        commands = []
        for command in recipe['original_script']:
            # A literal, complete environment.yml heredoc is data, not shell.
            if re.fullmatch(r"cat <<'([^']+)' > environment\.yml\n.*?\n\1\n?", command, re.S):
                continue
            commands.append(command)
        packages, upgrades = apt_recipe_operations(commands)
        if upgrades:
            raise RuntimeError('unmodeled APT upgrade in environment recipe: ' + logical)
        direct.update(packages)
    return base, direct


def _native_discovery_command(argv):
    timeout = _operation_timeout()
    with _registered_operation('native discovery subprocess', limit=timeout, supervised=True):
        process = subprocess.Popen([str(value) for value in argv], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True,
                                   env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        try:
            output, errors = process.communicate(timeout=timeout)
        except BaseException:
            _stop_native_process_group(process, cleanup_limit=timeout, cadence=_conda_progress_interval())
            raise
    if process.returncode:
        raise RuntimeError('native discovery command failed: ' + errors.decode(errors='replace'))
    return output


def _native_deb_index(pool, sha, path):
    module = _native_requirements_module()
    if not hasattr(pool, 'native_deb_indexes'):
        pool.native_deb_indexes = {}
    if sha not in pool.native_deb_indexes:
        pool.native_deb_indexes[sha] = json.loads(_native_discovery_command([
            sys.executable, '-I', '-B', module.__file__, 'deb-index', path]))
    return pool.native_deb_indexes[sha]


@contextlib.contextmanager
def _native_header_context(pool, lock, *, donor=None):
    module = _native_requirements_module()
    tools = {name: shutil.which(name, path='/usr/bin:/bin') for name in ('gcc', 'unzip', 'zstd')}
    if not all(tools.values()):
        raise RuntimeError('missing native discovery tools: ' + ', '.join(name for name, path in tools.items() if not path))
    with _registered_operation('native compiler profile'):
        profile = module.compiler_profile(tools['gcc'], _golden_target().architecture, timeout=_operation_timeout())
    golden = Path(__file__).resolve().parents[1]/'golden-include.tar'
    if golden.is_symlink() or not golden.is_file():
        raise RuntimeError('sealed Golden header snapshot missing')
    references = {sha for row in lock['environments'].values() for transaction in row['transactions']
                  for sha in transaction['packages']}
    python = {sha: lock['artifacts'][sha] for sha in references if lock['artifacts'][sha]['name']=='python'}
    if not python:
        raise RuntimeError('no locked CPython artifact found')
    evidence = {'schema': 1, 'scope': 'locked-cpython-public-headers', 'golden_include_sha256': digest(golden),
                'compiler_profile': profile, 'interpreters': {}}
    with tempfile.TemporaryDirectory(prefix='.native-header-probe-', dir=pool.stage) as scratch:
        directory = Path(scratch)
        system = directory/'golden'
        golden_metadata = json.loads(_native_discovery_command([sys.executable, '-I', '-B', module.__file__, 'golden-headers', golden, system]))
        for sha, item in sorted(python.items()):
            source = (donor/'objects'/'sha256' if donor is not None else pool.objects)/sha[:2]/sha
            if source.is_symlink() or not source.is_file():
                raise RuntimeError('locked native discovery input missing: ' + sha)
            if donor is not None:
                if digest(source)!=sha:
                    raise RuntimeError('retained CPython archive digest differs: ' + sha)
            else:
                pool.verify_object(sha)
            filename = urllib.parse.urlsplit(item['url']).path.rsplit('/', 1)[-1]
            _native_discovery_command([sys.executable, '-I', '-B', module.__file__, 'conda-headers', source, directory/sha, filename])
        indexes = {}
        def probe(archives):
            paths = {row['sha256']: pool.objects/row['sha256'][:2]/row['sha256'] for row in archives}
            if archives:
                for sha, path in sorted(paths.items()):
                    if sha not in indexes:
                        indexes[sha] = _native_deb_index(pool, sha, path)
                with _registered_operation('native APT header namespace'):
                    replaced = {name for row in archives for name in
                                (row['package'], row['package'] + ':' + row['architecture'])}
                    visible = module.merge_header_namespace(golden_metadata, {sha:indexes[sha] for sha in paths},
                        replaced_packages=replaced)
                    needed = defaultdict(set)
                    for sha, actual in visible.values():
                        if sha is not None and not (directory/'deb-files'/sha/actual).is_file():
                            needed[sha].add(actual)
                for sha, names in sorted(needed.items()):
                    cache = directory/'deb-files'/sha
                    cache.mkdir(parents=True, exist_ok=True)
                    query = directory/'extract-query.json'
                    query.write_text(json.dumps(sorted(names)))
                    _native_discovery_command([sys.executable, '-I', '-B', module.__file__,
                                               'deb-extract-files', paths[sha], cache, query])
                with tempfile.TemporaryDirectory(prefix='view-', dir=directory) as raw:
                    view = Path(raw)
                    with _registered_operation('materialize native header namespace'):
                        for alias, (sha, actual) in sorted(visible.items()):
                            source = directory/'deb-files'/sha/actual if sha is not None else system/actual.removeprefix('usr/include/')
                            target = view/alias
                            target.parent.mkdir(parents=True, exist_ok=True)
                            os.link(source, target)
                    return probe_tree(view)
            return probe_tree(system)
        def probe_tree(view):
            results = {}
            _pool_progress('Native header discovery', 0, len(python), 'interpreters')
            for index, (sha, item) in enumerate(sorted(python.items()), 1):
                with _registered_operation('CPython public header dependency probe'):
                    result = module.missing_python_headers(directory/sha, view, profile, timeout=_operation_timeout())
                results[sha] = {**result, 'version': item['version'], 'build': item['build']}
                _pool_progress('Native header discovery', index, len(python), 'interpreters')
            return results
        evidence['interpreters'] = probe(())
        evidence['missing'] = sorted({header for row in evidence['interpreters'].values() for header in row['missing']})
        yield evidence, probe


def _signed_contents_matches(pool, apt, ring, uri, suite, components, deb_arch, candidates, fingerprint):
    module = _native_requirements_module()
    endpoint = urllib.parse.urlsplit(uri)
    release_path = apt/'lists'/(endpoint.netloc + endpoint.path.rstrip('/').replace('/', '_') + '_dists_' + suite + '_InRelease')
    if release_path.is_symlink() or not release_path.is_file():
        raise RuntimeError('missing authenticated InRelease: ' + str(release_path))
    release = _native_discovery_command([sys.executable, '-I', '-B', module.__file__,
                                         'signed-release', ring, release_path, fingerprint]).decode('utf-8')
    indexes = module.signed_contents(release, suite, components, deb_arch)
    matches = {header: set() for header in candidates}
    query = apt/'native-contents-query.json'
    query.write_text(json.dumps({header: sorted(paths) for header, paths in candidates.items()}))
    entries = {row['sha256']: (uri+'/dists/'+suite+'/'+relative,
               pool.stage/'downloads'/hashlib.sha256((uri+'/dists/'+suite+'/'+relative).encode()).hexdigest())
               for relative, row in indexes.items()}
    for row in indexes.values():
        sha = row['sha256']
        _reuse_signed_apt_artifact(pool, sha, row['size'], pool.objects/sha[:2]/sha)
    if _POOL_PROGRESS is not None:
        measured = {row['sha256']: {'size': row['size']} for row in indexes.values()}
        volume = _sha_archive_plan(pool, entries, 'Signed native Contents indexes', measured=measured)
        _begin_download_phase(pool, 'Signed native Contents indexes', volume)
    for relative, row in sorted(indexes.items()):
        url = uri+'/dists/'+suite+'/'+relative
        sha = pool.download(url, 'apt', 'contents:'+suite+':'+relative, sha=row['sha256'])
        if pool.verify_object(sha)!=row['size']:
            raise RuntimeError('signed Contents size differs: '+relative)
        path = pool.objects/sha[:2]/sha
        rows = json.loads(_native_discovery_command([sys.executable, '-I', '-B', module.__file__, 'contents-file', path, query, relative]))
        for header, providers in rows.items():
            matches[header].update(tuple(row) for row in providers)
    return matches, {uri+'/dists/'+suite+'/'+relative: row for relative, row in indexes.items()}


def _native_contents_candidates(native_headers):
    module = _native_requirements_module()
    if 'candidate_paths' in native_headers:
        candidates = {name: set(paths) for name, paths in native_headers['candidate_paths'].items()}
        if set(candidates) != set(native_headers['missing']):
            raise RuntimeError('native observation paths differ from requested identities')
        return candidates
    return module.candidate_paths(native_headers['missing'], native_headers['compiler_profile']['multiarch'])


def _select_signed_native_providers(native_matches, historical_matches, roots):
    module = _native_requirements_module()
    # Native packages have the same precedence here as in the APT policy.
    # Historical indexes are evidence for names not supplied by the native suite.
    matches = {name: rows if rows else historical_matches.get(name, set())
               for name, rows in native_matches.items()}
    return module.unique_providers(matches, roots)


def _native_requirement_paths(requirements):
    adapter = Path(__file__).resolve().parents[1]/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    import runpy
    return runpy.run_path(str(adapter/'os_packages.py'))['native_requirement_paths'](requirements)


def _native_request_batch(requirements, optional):
    adapter = Path(__file__).resolve().parents[1]/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    import runpy
    return runpy.run_path(str(adapter/'os_packages.py'))['native_request_batch'](requirements, optional)


def _partition_native_providers(native_matches, historical_matches, roots, optional):
    # Only an explicitly exploratory lookup may have a negative signed result.
    unavailable = {key for key in optional if key in native_matches
                   and not native_matches[key] and not historical_matches.get(key)}
    discovered = _select_signed_native_providers(
        {key: rows for key, rows in native_matches.items() if key not in unavailable},
        historical_matches, roots)
    return discovered, unavailable


def _private_native_providers(discovered, native_matches, declared):
    """Historical SONAME-only demands are file imports, not system roots."""
    system = {row['package'] for key, row in discovered.items()
              if not key.startswith('soname:') or native_matches[key]} | set(declared)
    return {key: row for key, row in discovered.items()
            if key.startswith('soname:') and not native_matches[key]
            and row['package'] not in system}


def _acquire_private_native(pool, apt, opts, providers, deb_arch):
    """Acquire only the signed binary archives, without solving their dpkg transaction."""
    grouped = defaultdict(dict)
    for key, row in providers.items():
        grouped[row['package']][key] = row
    directory = apt/'isolated'
    directory.mkdir(exist_ok=True)
    records = []
    for package, needs in sorted(grouped.items()):
        with _registered_operation('signed private ELF archive identity'):
            result = subprocess.run(['apt-get', *opts, '-o', 'Acquire::ForceHash=SHA256',
                '--print-uris', 'download', package], capture_output=True, text=True,
                env={**os.environ, 'LC_ALL': 'C'}, timeout=_operation_timeout())
        if result.returncode:
            raise RuntimeError('private ELF archive selection failed: ' + package + '\n' + result.stdout + result.stderr)
        lines = [shlex.split(line) for line in result.stdout.splitlines() if line.startswith("'")]
        if len(lines) != 1 or len(lines[0]) != 4:
            raise RuntimeError('no unique signed private ELF archive: ' + package)
        url, filename, length, checksum = lines[0]
        _validate_https_endpoint(url)
        if (not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb', filename) or not length.isdecimal()
                or not re.fullmatch(r'SHA256:[0-9a-f]{64}', checksum)):
            raise RuntimeError('invalid signed private ELF archive identity: ' + package)
        sha, size = checksum.split(':', 1)[1], int(length)
        _reuse_signed_apt_artifact(pool, sha, size, pool.objects/sha[:2]/sha)
        if _POOL_PROGRESS is not None:
            entries = {sha: (url, pool.stage/'downloads'/hashlib.sha256(url.encode()).hexdigest())}
            volume = _sha_archive_plan(pool, entries, 'Signed private ELF archives', measured={sha: {'size':size}})
            _begin_download_phase(pool, 'Signed private ELF archives', volume)
        elif getattr(pool, 'download_budget', None) is not None:
            pool.download_budget(0 if pool.available(sha) else size)
        pool.download(url, 'apt', 'signed-private-elf-archive', sha=sha)
        if pool.verify_object(sha) != size:
            raise RuntimeError('signed private ELF archive size differs: ' + package)
        archive = pool.objects/sha[:2]/sha
        with _registered_operation('private ELF package control identity'):
            raw = subprocess.check_output(['dpkg-deb', '-f', str(archive)], text=True, timeout=_operation_timeout())
        fields = {key: value for line in raw.splitlines() if not line.startswith((' ', '\t'))
                  for key, sep, value in [line.partition(': ')] if sep}
        if fields.get('Package') != package or fields.get('Architecture') != deb_arch or not fields.get('Version'):
            raise RuntimeError('signed private ELF archive control identity differs: ' + package)
        module = _native_requirements_module()
        index = _native_deb_index(pool, sha, archive)
        isolated = {}
        payloads = {}
        for identity, row in sorted(needs.items()):
            entries = module.header_entries_from_index(index, row['paths'])
            members = {entry['archive_target'] for entry in entries.values()}
            if not entries or None in members or len(members) != 1:
                raise RuntimeError('private ELF provider lacks one regular payload: ' + identity)
            member, = members
            soname = identity.split('@', 1)[0].split(':', 1)[1]
            if member in payloads and payloads[member] != soname:
                raise RuntimeError('private ELF member has conflicting SONAME observations: ' + member)
            payloads[member] = soname
            row.update(paths=sorted(entries), archive_entries=entries, archive_sha256=sha, placement='isolated')
            isolated[identity] = {'member': member, 'soname': soname}
        with tempfile.TemporaryDirectory(prefix='.private-elf-', dir=apt) as scratch:
            query = Path(scratch)/'query.json'
            query.write_text(json.dumps(sorted(payloads)))
            target = Path(scratch)/'payload'
            _native_discovery_command([sys.executable, '-I', '-B', module.__file__, 'deb-extract-files', archive, target, query])
            hashes = {}
            for member, soname in payloads.items():
                binary = target/member
                with _registered_operation('private ELF SONAME verification'), binary.open('rb') as stream:
                    elf = module.elf_dynamic(stream, binary.stat().st_size)
                if elf['soname'] != [soname]:
                    raise RuntimeError('private ELF DT_SONAME differs: ' + member)
                hashes[member] = digest(binary)
            for record in isolated.values():
                record['sha256'] = hashes[record['member']]
        # The APT archive cache is separate and cannot mistake these for installable inputs.
        destination = directory/filename
        pool.link_verified_object(sha, destination)
        records.append({'sha256':sha, 'package':package, 'version':fields['Version'],
                        'architecture':deb_arch, 'private_libraries':isolated})
    return records


def _signed_apt_transaction(apt, opts, packages, deb_arch, *, private_packages=()):
    """Resolve archive identities from the signed index, not downloaded .deb bodies."""
    selected = _apt_simulate(opts, packages)
    overlap = {name.split(':')[0] for name in selected} & set(private_packages)
    if overlap:
        raise RuntimeError('APT system transaction includes isolated ELF packages: ' + ', '.join(sorted(overlap)))
    installed = _native_requirements_module().installed_packages((apt/'status').read_bytes())
    if not set(packages) <= {name.split(':')[0] for name in selected} | set(selected) | installed:
        raise RuntimeError('APT transaction omitted requested roots')
    cache = apt / 'measurement-archives'
    cache.mkdir(exist_ok=True)
    command = ['apt-get', *opts, '-o', 'Dir::Cache::Archives=' + str(cache),
               '-o', 'Acquire::ForceHash=SHA256', '--print-uris', '--download-only',
               '--reinstall', '-y', '--no-remove', 'install', *sorted(packages)]
    with _registered_operation('signed APT archive identities'):
        output = subprocess.check_output(command, text=True, env={**os.environ, 'LC_ALL':'C'}, timeout=_operation_timeout())
    archives = {}
    filenames = set()
    for line in output.splitlines():
        if not line.startswith("'"):
            continue
        parts = shlex.split(line)
        if (len(parts) != 4 or not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb', parts[1])
                or not parts[2].isdecimal() or not re.fullmatch(r'SHA256:[0-9a-f]{64}', parts[3])):
            raise RuntimeError('invalid signed APT archive identity: ' + line)
        url, filename, length, checksum = parts
        _validate_https_endpoint(url)
        sha = checksum.split(':', 1)[1]
        if sha in archives or filename in filenames:
            raise RuntimeError('duplicate signed APT archive identity')
        archives[sha] = {'url':url, 'size':int(length), 'filename':filename}
        filenames.add(filename)
    if not selected:
        if archives:
            raise RuntimeError('APT archives outside simulated transaction')
        return {}
    with _registered_operation('signed APT package metadata'):
        raw = subprocess.check_output(['apt-cache', *opts, 'show',
            *[name + '=' + version for name, version in sorted(selected.items())]],
            text=True, env={**os.environ, 'LC_ALL':'C'}, timeout=_operation_timeout())
    matched = {}
    for paragraph in re.split(r'\n\s*\n', raw):
        fields = {key: value for line in paragraph.splitlines() if not line.startswith((' ', '\t'))
                  for key, separator, value in [line.partition(': ')] if separator}
        sha = fields.get('SHA256')
        if sha not in archives:
            continue
        if (fields.get('Size') != str(archives[sha]['size'])
                or not fields.get('Package') or not fields.get('Version')
                or fields.get('Architecture') not in ('all', deb_arch)):
            raise RuntimeError('signed APT index disagrees with archive selection')
        record = {key.lower():fields[key] for key in ('Package','Version','Architecture')}
        if matched.setdefault(sha, record) != record:
            raise RuntimeError('conflicting signed APT package metadata')
    if set(matched) != set(archives) or {(row['package'], row['version']) for row in matched.values()} != {
            (name.split(':')[0],version) for name,version in selected.items()} or len(matched) != len(selected):
        raise RuntimeError('signed APT metadata differs from simulated transaction')
    return {sha: {**row, **matched[sha]} for sha, row in sorted(archives.items())}


def _acquire_planned_apt(pool, planned, identities):
    """Admit only archives demanded by an actual native discovery operation."""
    if not set(identities) <= planned.keys():
        raise RuntimeError('APT probe archive outside signed transaction')
    for sha in sorted(identities):
        row = planned[sha]
        destination = pool.stage / 'apt/archives' / row['filename']
        destination.parent.mkdir(parents=True, exist_ok=True)
        _reuse_signed_apt_artifact(pool, sha, row['size'], pool.objects/sha[:2]/sha,
                                   archive_name=row['filename'])
        if pool.available(sha):
            pool.reference(sha, 'apt', 'signed-apt-closure', row['size'])
            if pool.by_url.setdefault(row['url'], sha) != sha:
                raise RuntimeError('conflicting signed APT origin')
        else:
            if getattr(pool, 'download_budget', None) is not None:
                pool.download_budget(row['size'])
            pool.download(row['url'], 'apt', 'signed-apt-closure', sha=sha)
        if pool.verify_object(sha) != row['size']:
            raise RuntimeError('signed APT archive size differs')
        pool.link_verified_object(sha, destination)
    return [dict(sha256=sha, **{key: planned[sha][key] for key in ('package','version','architecture')})
            for sha in sorted(identities)]


def _discover_apt_transaction(pool, apt, opts, packages, deb_arch, providers, *, private_packages=()):
    planned = _signed_apt_transaction(apt, opts, packages, deb_arch, private_packages=private_packages)
    required = {sha for sha, row in planned.items() if any(provider['package'] == row['package'] for provider in providers.values())}
    _acquire_planned_apt(pool, planned, required)
    for key, provider in providers.items():
        matches = [sha for sha in required if planned[sha]['package'] == provider['package']]
        if len(matches) != 1:
            raise RuntimeError('native provider lacks unique signed APT archive: ' + key)
        sha, = matches
        path = pool.objects / sha[:2] / sha
        module = _native_requirements_module()
        entries = module.header_entries_from_index(_native_deb_index(pool, sha, path), set(provider['paths']))
        if not entries:
            raise RuntimeError('signed native provider does not own required path: ' + key)
        provider.update(paths=sorted(entries), archive_entries=entries, archive_sha256=sha)
    pool._planned_apt = planned
    write_new(pool.stage/'metadata/apt-acquisition.json', _planned_json(planned))
    return [dict(sha256=sha, **{key: row[key] for key in ('package','version','architecture')})
            for sha, row in planned.items()]


def project_apt_inventory(inventory, planned, closure):
    expected = {row['sha256']: row for row in closure['resolved'] if 'private_libraries' not in row}
    if (set(planned) != set(expected) or any(
            any(row[key] != expected[sha][key] for key in ('package', 'version', 'architecture'))
            for sha, row in planned.items())):
        raise RuntimeError('signed APT acquisition plan differs from resolved closure')
    objects = dict(inventory['objects'])
    files = {row['path']: row for row in inventory['files']}
    origins = dict(inventory['url_index'])
    provenance = {category: {key:list(shas) for key, shas in groups.items()}
                  for category, groups in inventory['provenance'].items()}
    for sha, row in sorted(planned.items()):
        if (not SHA.fullmatch(sha) or set(row) != {'url','size','filename','package','version','architecture'}
                or type(row['size']) is not int or row['size'] < 0
                or not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb', row['filename'])
                or any(not isinstance(row[key], str) or not row[key] for key in ('package','version','architecture'))):
            raise RuntimeError('invalid signed APT acquisition identity')
        _validate_https_endpoint(row['url'])
        path = f'objects/sha256/{sha[:2]}/{sha}'
        entry = {'path':path,'size':row['size'],'sha256':sha}
        alias = {**entry, 'path':'apt/archives/' + row['filename']}
        if (objects.setdefault(sha, entry) != entry or files.setdefault(path, entry) != entry
                or files.setdefault(alias['path'], alias) != alias or origins.setdefault(row['url'], sha) != sha):
            raise RuntimeError('signed APT archive differs from discovery inventory')
        hashes = provenance.setdefault('apt', {}).setdefault('signed-apt-closure', [])
        if sha not in hashes:
            hashes.append(sha)
    return {**inventory, 'objects':objects,'files':[row for _,row in sorted(files.items())],
            'url_index':origins,'provenance':provenance}


def apt_closure(pool,packages, *, native_headers=None, native_probe=None, base_roots=(), native_requests=None, native_optional=(), discovery=False):
    """One authenticated APT source policy and an iterative native header closure.

    Uses an isolated APT state/list/archive directory and only download-only
    operations. Ubuntu's installed status and package lists never participate.
    """
    deb_arch=_target_debian_architecture()
    stage=pool.stage;apt=stage/'apt';apt.mkdir(exist_ok=True)
    for name in ('lists','archives','partial','sourceparts'):(apt/name).mkdir(exist_ok=True)
    (apt/'lists'/'partial').mkdir(exist_ok=True)
    (apt/'archives'/'partial').mkdir(exist_ok=True)
    ring=apt/'kali.gpg'
    _apt_signing_ring(pool, ring, 'https://archive.kali.org/archive-key.asc', KALI_SIGNING_FPR,
                      'signing-key', exact_primary=False)
    sources=apt/'sources.list'
    uri, suite = 'https://http.kali.org/kali', 'kali-last-snapshot'
    components = ('main', 'contrib', 'non-free', 'non-free-firmware')
    write_new(sources,'deb [arch='+deb_arch+' signed-by='+str(ring)+','+KALI_SIGNING_FPR+'] '+uri+' '+suite+' '+' '.join(components)+'\n')
    golden=Path(__file__).resolve().parents[1]/'golden-packages.txt'
    if golden.is_symlink() or not golden.is_file():
        raise RuntimeError('authenticated golden package inventory is missing')
    contents=golden.read_bytes()
    expected=_golden_dependency()['apt_package_manifest_sha256']
    if hashlib.sha256(contents).hexdigest()!=expected:
        raise RuntimeError('golden package inventory SHA-256 differs')
    status_source=golden.with_name('golden-dpkg-status')
    if status_source.is_symlink() or not status_source.is_file():
        raise RuntimeError('authenticated golden dpkg status is missing')
    status_bytes=status_source.read_bytes()
    status=apt/'status'
    write_new(status,status_bytes)
    _verify_golden_dpkg_inventory(apt,contents)
    requested = set(packages)
    satisfied_base = set(base_roots) & _native_requirements_module().installed_packages(status_bytes) if base_roots else set()
    packages = requested - satisfied_base
    providers = {}
    private = {}
    declared = set(requested)
    preferences=apt/'preferences'
    write_new(preferences,'')
    opts=['-o','Dir::Etc::sourcelist='+str(sources),'-o','Dir::Etc::sourceparts=-',
          '-o','Dir::Etc::preferences='+str(preferences),'-o','Dir::Etc::preferencesparts=-',
          '-o','APT::Get::allow-Downgrades=false',
          '-o','Dir::State::Lists='+str(apt/'lists'),'-o','Dir::State::status='+str(status),
          '-o','Dir::Cache::Archives='+str(apt/'archives'),
          '-o','APT::Get::AllowUnauthenticated=false',
          '-o','Acquire::AllowInsecureRepositories=false',
          '-o','APT::Architecture='+deb_arch,'-o','APT::Architectures='+deb_arch,'-o','APT::Get::Assume-Yes=true',
          '-o','Acquire::Languages=none','-o','Dir::Cache::pkgcache=','-o','Dir::Cache::srcpkgcache=']
    opts.extend(('-o', 'Acquire::Retries=' + str(_network_retries()[0] - 1)))
    _prepare_signed_apt_indexes(pool, apt, uri, suite, components, deb_arch, ring, KALI_SIGNING_FPR)
    target_requests = native_requests is not None
    if target_requests:
        if native_headers is not None or native_probe is not None:
            raise RuntimeError('target observations and host header simulation cannot be combined')
        batch = _native_request_batch(native_requests, native_optional)
        native_requests = batch['requirements']
        native_optional = set(batch['optional'])
        native_headers = {'schema': 2, 'scope': 'target-native-observations',
                          'missing': sorted(native_requests), 'candidate_paths': native_requests}
    elif native_optional:
        raise RuntimeError('exploratory lookups require observed target requirements')
    elif (native_headers is None) != (native_probe is None):
        raise RuntimeError('native header discovery requires its live probe context')
    pending = set(native_headers['missing']) if native_headers is not None else set()
    rounds = []
    historical = []
    missing = set()

    def enable_historical():
        nonlocal opts, historical
        if historical:
            return
        extra_sources, extra_pins, historical = _apt_historical_sources(pool, apt, deb_arch)
        combined = apt/'sources-historical.list'
        combined_preferences = apt/'preferences-historical'
        write_new(combined, sources.read_text()+extra_sources)
        write_new(combined_preferences, extra_pins)
        opts = [('Dir::Etc::sourcelist='+str(combined) if value.startswith('Dir::Etc::sourcelist=')
                 else 'Dir::Etc::preferences='+str(combined_preferences) if value.startswith('Dir::Etc::preferences=')
                 else value) for value in opts]

    while True:
        if native_headers is not None and pending:
            query = {**native_headers, 'missing': sorted(pending)}
            candidates = _native_contents_candidates(query)
            native_matches, indexes = _signed_contents_matches(
                pool, apt, ring, uri, suite, components, deb_arch, candidates, KALI_SIGNING_FPR)
            historical_matches = {}
            absent_paths = {name: paths for name, paths in candidates.items() if not native_matches[name]}
            if absent_paths:
                enable_historical()
                for source in _apt_historical_policy():
                    other_suite = source['suite']
                    if other_suite not in historical:
                        raise RuntimeError('historical Contents source was not admitted to APT')
                    matches, evidence = _signed_contents_matches(
                        pool, apt, apt/('historical-'+other_suite+'.gpg'),
                        source['uri'], other_suite, source['components'], deb_arch,
                        absent_paths, source['fingerprint'])
                    indexes.update(evidence)
                    for name, rows in matches.items():
                        historical_matches.setdefault(name, set()).update(rows)
            discovered, unavailable = _partition_native_providers(
                native_matches, historical_matches, requested, native_optional)
            if target_requests:
                if unavailable:
                    native_headers['unavailable'] = {key: sorted(candidates[key]) for key in sorted(unavailable)}
                for identity, row in discovered.items():
                    row['observed_paths'] = sorted(candidates[identity])
            if set(discovered) | unavailable != pending or set(discovered) & set(providers):
                raise RuntimeError('native header provider closure did not advance')
            providers.update(discovered)
            native_headers.setdefault('contents_indexes', {}).update(indexes)
            private.update(_private_native_providers(discovered, native_matches, declared))
            roots = {row['package'] for row in discovered.values()}
            requested.update(roots)
            packages.update(row['package'] for key, row in discovered.items() if key not in private)
        absent = _apt_missing_roots(opts, packages)
        if absent and not historical:
            missing.update(absent)
            enable_historical()
            absent = _apt_missing_roots(opts, packages)
        if absent:
            raise RuntimeError('configured APT sources lack requested roots: ' + ', '.join(sorted(absent)))
        _pool_progress('Signed APT dependency simulation')
        transaction = _discover_apt_transaction if discovery else _download_apt_transaction
        if discovery and native_probe is not None:
            raise RuntimeError('signed metadata planning cannot execute a live native probe')
        meta = transaction(pool, apt, opts, packages, deb_arch,
                           {key: row for key, row in providers.items() if key not in private},
                           private_packages={row['package'] for row in private.values()})
        if private:
            if not target_requests or native_probe is not None:
                raise RuntimeError('private ELF provider requires an actual target observation')
            meta.extend(_acquire_private_native(pool, apt, opts, private, deb_arch))
        if native_probe is None:
            break
        observed = native_probe(meta)
        if set(observed) != set(native_headers['interpreters']):
            raise RuntimeError('native probe interpreter identity changed')
        unresolved = {header for row in observed.values() for header in row['missing']}
        for sha, row in observed.items():
            prior = native_headers['interpreters'][sha]
            if any(prior[key] != row[key] for key in ('version', 'build', 'public_header')):
                raise RuntimeError('native probe interpreter changed: ' + sha)
            prior['missing'] = sorted(set(prior['missing']) | set(row['missing']))
            prior['final_missing'] = row['missing']
        rounds.append({'requested': sorted(packages), 'unresolved': sorted(unresolved)})
        if not unresolved:
            break
        pending = unresolved - set(providers)
        if not pending:
            raise RuntimeError('native header closure made no progress: ' + ', '.join(sorted(unresolved)))
    if native_headers is not None:
        native_headers['missing'] = sorted(providers)
        if not target_requests:
            native_headers['rounds'] = rounds
    native_roots = {row['package'] for row in providers.values()}
    write_new(stage/'metadata'/'apt-closure.json',json.dumps({
        'requested':sorted(requested),'resolved':meta,
        **({'native_discovery': {**native_headers, 'providers': providers},
            'base_satisfied_by_golden': sorted(satisfied_base-native_roots)} if native_headers is not None else {}),
        'missing_in_kali':sorted(missing),'historical_suites':historical,
        'golden_package_inventory_sha256':expected,
        'golden_dpkg_status_sha256':hashlib.sha256(status_bytes).hexdigest()},sort_keys=True))


def _download_apt_transaction(pool, apt, opts, packages, deb_arch, providers, *, private_packages=()):
    plan = _apt_simulate(opts, packages)
    overlap = {name.split(':')[0] for name in plan} & set(private_packages)
    if overlap:
        raise RuntimeError('APT system transaction includes isolated ELF packages: ' + ', '.join(sorted(overlap)))
    installed = _native_requirements_module().installed_packages((apt/'status').read_bytes())
    selected_roots = {name.split(':')[0] for name in plan} | set(plan) | installed
    if not set(packages) <= selected_roots:
        raise RuntimeError('APT transaction omitted requested roots: ' + ', '.join(sorted(set(packages)-selected_roots)))
    command=['apt-get',*opts,'--download-only','--reinstall','-y','--no-remove','install',*sorted(packages)]
    expected_archives = _apt_archive_volume(pool,opts,packages,apt)
    if _POOL_PROGRESS is None:
        _run_apt_downloads(command)
    else:
        _run_apt_downloads(command,progress=lambda: _observe_apt_archives(apt,expected_archives))
    debs=sorted((apt/'archives').glob('*.deb'))
    meta=[]
    native_archives=[]
    selected={(name.split(':')[0],version) for name,version in plan.items()}
    received=set()
    for path in debs:
        control=subprocess.check_output(['dpkg-deb','-f',str(path)],text=True,timeout=_operation_timeout())
        fields={}
        for field in ('Package','Version','Architecture'):
            found=re.search(r'^'+field+r':\s*(\S+)\s*$',control,flags=re.M)
            if not found:raise RuntimeError('APT archive missing '+field+': '+path.name)
            fields[field]=found.group(1)
        identity=(fields['Package'],fields['Version'])
        if identity not in selected or path.name not in expected_archives:
            retained=apt/'retained'/digest(path)
            retained.mkdir(parents=True,exist_ok=True)
            path.rename(retained/path.name)
            continue
        if identity in received or fields['Architecture'] not in ('all',deb_arch):
            raise RuntimeError('duplicate or foreign APT archive: '+path.name)
        received.add(identity)
        sha=expected_archives[path.name]
        object_path=pool.objects/sha[:2]/sha
        if object_path.is_file() and path.samefile(object_path):
            pool.verify_object(sha)
        elif digest(path) != sha:
            raise RuntimeError('APT archive SHA-256 differs from signed index: '+path.name)
        pool.put(path,'apt','signed-apt-closure',verified_sha=sha)
        meta.append({'sha256':sha,'package':fields['Package'],
                     'version':fields['Version'],'architecture':fields['Architecture']})
        needs = {header: row for header, row in providers.items() if row['package']==fields['Package']}
        if needs:
            native_archives.append((path, sha, fields, needs))
    if set(expected_archives) != {path.name for path in debs if path.is_file()} or received!=selected or not meta:
        raise RuntimeError('downloaded APT archives differ from signed transaction')
    for row in providers.values():
        row.pop('archive_sha256', None)
        row.pop('archive_entries', None)
    for path, sha, fields, needs in native_archives:
        module = _native_requirements_module()
        index = _native_deb_index(pool, sha, path)
        with _registered_operation('verify signed native provider paths'):
            contained = module.header_entries_from_index(index,
                {name for row in needs.values() for name in row['paths']})
        for header, row in needs.items():
            actual = sorted(set(row['paths']) & contained.keys())
            if not actual:
                raise RuntimeError('selected native header provider does not own an indexed path: '
                                   + fields['Package'] + ' ' + fields['Version'] + ': ' + header + ' (' + ', '.join(row['paths']) + ')')
            row['paths'] = actual
            row['archive_sha256'] = sha
            row['archive_entries'] = {name: contained[name] for name in actual}
    offline_lists=apt/'offline-lists'
    offline_lists.mkdir(exist_ok=True)
    offline_opts=_apt_offline_options(opts,offline_lists)
    replay=_apt_simulate(offline_opts,{str(path.absolute()) for path in debs if path.is_file()})
    if {(name.split(':')[0],version) for name,version in replay.items()}!=selected:
        raise RuntimeError('offline APT replay differs from signed transaction')
    if any('archive_sha256' not in row for row in providers.values()):
        raise RuntimeError('native provider archive is absent from signed transaction')
    return meta


def _packaging_symbols():
    """Use the explicit packaging dependency required by target_environment."""
    from packaging.markers import default_environment
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version, InvalidVersion
    return Requirement, SpecifierSet, Version, InvalidVersion, default_environment


@functools.lru_cache(maxsize=1)
def _target_environment_module():
    adapter=Path(__file__).resolve().parents[1]/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    module_path=adapter/'target_environment.py'
    spec=importlib.util.spec_from_file_location('swegym_target_environment',module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError('target environment model is unavailable')
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


@functools.lru_cache(maxsize=1)
def _golden_target():
    dependency=_golden_dependency()
    try:
        target=_target_environment_module().TargetEnvironment.from_dict(
            dependency['target_environment'])
        if target.source!='verified-target-interpreter':
            raise ValueError('golden target source differs')
        return target
    except (KeyError,TypeError,ValueError) as exc:
        raise RuntimeError('verified Kali target environment identity is invalid') from exc


def _locked_target(lock, env_hash, transaction_key):
    try:
        return _target_environment_module().locked_transaction_target(
            lock,env_hash,transaction_key,base_target=_golden_target())
    except (KeyError,TypeError,ValueError) as exc:
        raise RuntimeError('unable to derive exact locked target environment') from exc


def _coerce_target(value):
    module=_target_environment_module()
    if isinstance(value,module.TargetEnvironment):return value
    if isinstance(value,dict):
        try:return module.TargetEnvironment.from_dict(value)
        except (TypeError,ValueError) as exc:raise RuntimeError('invalid serialized target environment') from exc
    # Legacy helper callers may provide an exact patch version.  Production
    # callers pass transaction-derived TargetEnvironment objects so the Python
    # artifact identity is never inferred from a minor version.
    text=str(value)
    if re.fullmatch(r'\d+\.\d+\.\d+',text) is None:
        raise RuntimeError('target dependency resolution requires an exact Python patch identity')
    adapter=Path(__file__).resolve().parents[1]/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    lock=json.loads((adapter/'conda-lock.json').read_bytes())
    matches=[(sha,item) for sha,item in lock.get('artifacts',{}).items()
             if item.get('name')=='python' and str(item.get('version'))==text]
    if len(matches)!=1:
        raise RuntimeError('exact Python version does not identify one locked interpreter artifact: '+text)
    sha,_item=matches[0]
    return module.conda_target(full_version=text,base_target=_golden_target(),
                               python_artifact_sha256=sha,source='locked-conda-version:'+text)


def _target_provenance(value):
    return _coerce_target(value)


def _target_marker_environment(value):
    return _coerce_target(value).markers


class _SingleFlightCache:
    """Deduplicate concurrent immutable metadata work without serializing unrelated keys."""
    def __init__(self):
        self._lock=threading.Lock()
        self._values={}
        self._pending={}

    def peek(self,key):
        """Read only completed immutable metadata, never wait for network work."""
        with self._lock:
            return self._values.get(key)

    def get_or_compute(self,key,producer):
        with self._lock:
            if key in self._values:return self._values[key]
            future=self._pending.get(key)
            owner=future is None
            if owner:
                future=_OwnedFuture()
                self._pending[key]=future
        if not owner:return _shared_future_result(future)
        try:
            value=producer()
        except BaseException as exc:
            with self._lock:
                self._pending.pop(key,None)
                future.set_exception(exc)
            raise
        with self._lock:
            self._values[key]=value
            self._pending.pop(key,None)
            future.set_result(value)
        return value


def _memo_get_or_compute(cache,key,producer):
    if cache is None:return producer()
    if isinstance(cache,_SingleFlightCache):return cache.get_or_compute(key,producer)
    if key not in cache:cache[key]=producer()
    return cache[key]


class _BoundedCoreMetadataCache:
    """Single-flight immutable metadata cache with a versioned byte budget."""
    def __init__(self):
        from collections import OrderedDict
        self._lock = threading.Lock()
        self._values = OrderedDict()
        self._pending = {}
        self._size = 0
        self._limit = None

    def get_or_compute(self, key, producer):
        with self._lock:
            if key in self._values:
                self._values.move_to_end(key)
                return self._values[key]
            future = self._pending.get(key)
            owner = future is None
            if owner:
                future = _OwnedFuture()
                self._pending[key] = future
        if not owner:
            return _shared_future_result(future)
        try:
            value = producer()
            if not isinstance(value, bytes):
                raise RuntimeError('cached PyPI core metadata must be immutable bytes')
            with self._lock:
                if self._limit is None:
                    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
                    if policy.is_symlink() or not policy.is_file():
                        raise RuntimeError('missing versioned metadata cache policy')
                    with policy.open('rb') as stream:
                        limit = tomllib.load(stream)['acquisition']['pip_solver_cache_max_bytes']
                    if type(limit) is not int or limit < 1:
                        raise RuntimeError('invalid verified metadata cache budget')
                    self._limit = limit
                if len(value) <= self._limit:
                    while self._values and self._size + len(value) > self._limit:
                        _, old = self._values.popitem(last=False)
                        self._size -= len(old)
                    self._values[key] = value
                    self._size += len(value)
                self._pending.pop(key)
                future.set_result(value)
            return value
        except BaseException as exc:
            with self._lock:
                self._pending.pop(key, None)
                future.set_exception(exc)
            raise


_PYPI_JSON_CACHE=_SingleFlightCache()
_PYPI_CORE_METADATA_CACHE=_BoundedCoreMetadataCache()


def _pypi_json(url, *, limit=16*1024*1024):
    def load():
        raw=_read_https(url,timeout=90,limit=limit,user_agent='gpt-trace-dependency-pool/3',
                        expected_host='pypi.org')
        try:return json.loads(raw)
        except ValueError as exc:raise RuntimeError('invalid PyPI metadata JSON') from exc
    return _PYPI_JSON_CACHE.get_or_compute((url,limit),load)


_PYPI_SIMPLE_CACHE=_SingleFlightCache()


def _pypi_simple_project(name):
    """Read PyPI's compact PEP 691/700 project index for canonical release identities."""
    normalized=_normalized_package_name(name)
    def load():
        url='https://pypi.org/simple/'+urllib.parse.quote(normalized,safe='')+'/'
        raw=_read_https(url,timeout=90,limit=16*1024*1024,
                        user_agent='gpt-trace-dependency-pool/4',expected_host='pypi.org',
                        accept='application/vnd.pypi.simple.v1+json')
        try:payload=json.loads(raw)
        except ValueError as exc:raise RuntimeError('invalid PyPI Simple API JSON') from exc
        meta=payload.get('meta');versions=payload.get('versions')
        if (not isinstance(meta,dict) or not isinstance(meta.get('api-version'),str)
                or not re.fullmatch(r'1\.\d+',meta['api-version'])
                or _normalized_package_name(payload.get('name',''))!=normalized
                or not isinstance(versions,list) or not all(isinstance(row,str) for row in versions)):
            raise RuntimeError('unsupported/incomplete PyPI Simple API project metadata: '+name)
        return tuple(versions)
    return _PYPI_SIMPLE_CACHE.get_or_compute(normalized,load)


def _canonical_pypi_release(name,version_text):
    """Map a PEP 440 exact pin to the one stored PyPI release identity."""
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    try:wanted=Version(version_text)
    except InvalidVersion as exc:raise RuntimeError('invalid exact PyPI version: '+version_text) from exc
    matches=[]
    for stored in _pypi_simple_project(name):
        try:
            if Version(stored)==wanted:matches.append(stored)
        except InvalidVersion:
            continue
    if len(matches)!=1:
        raise RuntimeError('exact PyPI requirement does not identify one stored release: '
                           +name+'=='+version_text)
    return matches[0]


def _pypi_exact_release(name,version_text):
    """Fetch an exact release directly; consult the project index only for an alias 404."""
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    try:wanted=Version(version_text)
    except InvalidVersion as exc:raise RuntimeError('invalid exact PyPI version: '+version_text) from exc
    quoted_name=urllib.parse.quote(name,safe='')
    def endpoint(stored):
        return ('https://pypi.org/pypi/'+quoted_name+'/'
                +urllib.parse.quote(stored,safe='')+'/json')
    stored=version_text
    try:
        payload=_pypi_json(endpoint(stored))
    except urllib.error.HTTPError as exc:
        if exc.code!=404:raise
        stored=_canonical_pypi_release(name,version_text)
        payload=_pypi_json(endpoint(stored))
    info=payload.get('info');files=payload.get('urls')
    if not isinstance(info,dict) or not isinstance(files,list):
        raise RuntimeError('PyPI release metadata is incomplete for '+name+'=='+version_text)
    try:same_version=Version(str(info.get('version','')))==wanted
    except InvalidVersion:same_version=False
    if (_normalized_package_name(info.get('name',''))!=_normalized_package_name(name) or not same_version):
        raise RuntimeError('PyPI release metadata identity differs for '+name+'=='+version_text)
    return str(info['version']),payload


def _constraint_specifiers(name, constraints, python_version):
    Requirement,_,_,_,_=_packaging_symbols()
    env=_target_marker_environment(python_version)
    result=[]
    normalized=_normalized_package_name(name)
    for row in constraints:
        try:req=Requirement(row)
        except Exception as exc:raise RuntimeError('invalid pip constraint: '+row) from exc
        if _normalized_package_name(req.name)!=normalized:continue
        if req.url:raise RuntimeError('URL constraints are unsupported for source fallback')
        if req.marker is not None and not req.marker.evaluate(env):continue
        result.append(req.specifier)
    return result


# GPT_TRACE_SWEGYM_CONSERVATIVE_VERSION_POLICY_V2
def normalize_legacy_source_requirement(value):
    """Preserve packaging 21.3 ``>=N.*`` semantics for modern candidates.

    packaging 21.3 accepted this non-standard spelling through LegacySpecifier.
    For the PEP 440-valid release candidates admitted by this resolver, its
    inclusive lower bound begins at ``N.dev0`` when prereleases are considered.
    ``>=N.dev0`` therefore preserves the historical candidate set, unlike
    ``==N`` (too narrow) or ``>=N`` (drops prereleases of N).  No other invalid
    wildcard operator is rewritten.
    """
    if not isinstance(value,str):raise RuntimeError('non-string source dependency metadata')
    Requirement,_,_,_,_=_packaging_symbols()
    try:return str(Requirement(value))
    except Exception as original:
        head,separator,marker=value.partition(';')
        rewritten=re.sub(
            r'(?<![=!<>~])>=\s*(\d+(?:\.\d+)*)\.\*(?=\s*(?:[,)]|$))',
            lambda match: '>='+match.group(1)+'.dev0',
            head,
        )
        if rewritten==head:
            raise RuntimeError('invalid source dependency metadata: '+value) from original
        candidate=rewritten+(separator+marker if separator else '')
        try:return str(Requirement(candidate))
        except Exception as exc:
            raise RuntimeError('invalid source dependency metadata: '+value) from exc


def _parse_wheel_filename(value):
    from packaging.utils import parse_wheel_filename
    return parse_wheel_filename(value)


def _parse_sdist_filename(value):
    from packaging.utils import parse_sdist_filename
    return parse_sdist_filename(value)


def _cached_version_file_identity(path):
    """Identify a regular, non-symlinked index input without reading its contents."""
    if path.is_symlink() or not path.is_file():
        return None
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _cached_version_directory_identity(path):
    """Detect additions/removals without re-reading every historical checkpoint."""
    if not path.is_dir():
        return None
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _cached_version_plan_rows(pool, plan):
    """Index the same candidate evidence as the historical per-package scan."""
    if not isinstance(plan, dict):
        return set()
    rows = (plan.get('packages', []) if isinstance(plan.get('packages'), list)
            else plan.get('source_archives', []))
    result = set()
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('name'), str)
                or not isinstance(row.get('version'), str)
                or not SHA.fullmatch(str(row.get('sha256', '')))):
            continue
        sha = row['sha256']
        result.add((_normalized_package_name(row['name']), row['version'],
                    pool.objects / sha[:2] / sha))
    return result


def _cached_version_replace(index, kind, path, identity, rows):
    """Replace only one changed input, keeping evidence from other plans intact."""
    files = index['files'][kind]
    prior = files.pop(path, None)
    if prior is not None:
        for name, version, artifact in prior[1]:
            by_version = index['versions'][name]
            sources = by_version[version]
            sources.remove((path, artifact))
            if not sources:
                del by_version[version]
            if not by_version:
                del index['versions'][name]
    if identity is None:
        return
    rows = frozenset(rows)
    files[path] = identity, rows
    for name, version, artifact in rows:
        index['versions'].setdefault(name, {}).setdefault(version, set()).add((path, artifact))


def _cached_version_refresh(pool, index):
    """Refresh the index only when a relevant directory was modified.

    Existing JSON files are not decoded again unless their file identity changed.
    New CAS objects need no refresh: existence is checked at the point of use.
    The caller holds the Pool's dedicated version-index lock.
    """
    inputs = (
        ('wheels', pool.stage / 'wheels' / 'shared', '*.whl'),
        ('plans', pool.stage / 'metadata', 'pip-plan-*.json'),
    )
    for kind, directory, pattern in inputs:
        signature = _cached_version_directory_identity(directory)
        if signature == index['directories'].get(kind):
            continue
        current = set(directory.glob(pattern)) if signature is not None else set()
        for path in set(index['files'][kind]).difference(current):
            _cached_version_replace(index, kind, path, None, ())
        for path in current:
            identity = _cached_version_file_identity(path)
            previous = index['files'][kind].get(path)
            if previous is not None and previous[0] == identity:
                continue
            if identity is None:
                rows = ()
            elif kind == 'wheels':
                try:
                    name, version, _, _ = _parse_wheel_filename(path.name)
                    rows = ((_normalized_package_name(name), str(version), path),)
                except Exception:
                    rows = ()
            else:
                try:
                    plan = json.loads(path.read_bytes())
                except (OSError, ValueError, TypeError):
                    rows = ()
                else:
                    rows = _cached_version_plan_rows(pool, plan)
            _cached_version_replace(index, kind, path, identity, rows)
        index['directories'][kind] = signature


def _cached_python_versions(pool, name):
    """Find retained versions by indexed evidence, without repeated full scans.

    A Pool owns one concurrency-safe index. Published plans are incorporated
    atomically, and external directory additions are discovered incrementally.
    Cached artifact paths are still checked for existence and symlink replacement
    at every read, preserving the original reuse eligibility rule.
    """
    normalized = _normalized_package_name(name)
    with pool._cached_version_lock:
        index = getattr(pool, '_cached_python_version_index', None)
        if index is None:
            index = {'directories': {}, 'files': {'wheels': {}, 'plans': {}},
                     'versions': {}}
            pool._cached_python_version_index = index
        _cached_version_refresh(pool, index)
        return {version for version, sources in index['versions'].get(normalized, {}).items()
                if any(artifact.is_file() and not artifact.is_symlink()
                       for _origin, artifact in sources)}


def _cached_python_versions_snapshot(pool):
    """Freeze reusable package-version preferences before concurrent closure solving."""
    result=defaultdict(set)
    shared=pool.stage/'wheels'/'shared'
    if shared.is_dir():
        for wheel in shared.glob('*.whl'):
            if wheel.is_symlink() or not wheel.is_file():continue
            try:wheel_name,version,_,_=_parse_wheel_filename(wheel.name)
            except Exception:continue
            result[_normalized_package_name(wheel_name)].add(str(version))
    metadata=pool.stage/'metadata'
    if metadata.is_dir():
        for path in metadata.glob('pip-plan-*.json'):
            if path.is_symlink() or not path.is_file():continue
            try:plan=json.loads(path.read_bytes())
            except (OSError,ValueError,TypeError):continue
            if (not isinstance(plan,dict) or plan.get('optional_failed')
                    or plan.get('plan_schema')!=PIP_PLAN_SCHEMA):
                continue
            rows=plan.get('packages',[])
            if not isinstance(rows,list):continue
            for row in rows:
                if (not isinstance(row,dict) or not isinstance(row.get('name'),str)
                        or not isinstance(row.get('version'),str)
                        or not SHA.fullmatch(str(row.get('sha256','')))):
                    continue
                target=pool.objects/row['sha256'][:2]/row['sha256']
                if target.is_file() and not target.is_symlink():
                    result[_normalized_package_name(row['name'])].add(row['version'])
    return {name:frozenset(versions) for name,versions in result.items()}


def _select_source_release(pool, requirement, python_version, constraints=()):
    Requirement,SpecifierSet,Version,InvalidVersion,_=_packaging_symbols()
    normalized_requirement=normalize_legacy_source_requirement(requirement)
    try:req=Requirement(normalized_requirement)
    except Exception as exc:raise RuntimeError('invalid source fallback requirement: '+requirement) from exc
    if req.url:raise RuntimeError('source fallback does not accept URL requirements')
    env=_target_marker_environment(python_version)
    if req.marker is not None and not req.marker.evaluate(env):
        raise RuntimeError('source fallback selected an inactive marker: '+requirement)
    constraint_specs=_constraint_specifiers(req.name,constraints,python_version)
    target=Version(env['python_full_version'])
    exact_specs=[item for item in req.specifier if item.operator=='==' and '*' not in item.version]
    exact_text=exact_specs[0].version if len(exact_specs)==1 else None
    exact_version=None
    if exact_text is not None:
        try:exact_version=Version(exact_text)
        except InvalidVersion:exact_version=None
    if (exact_version is not None
            and all(not spec or spec.contains(exact_version,prereleases=None) for spec in constraint_specs)):
        stored_version,release=_pypi_exact_release(req.name,exact_text)
        releases={stored_version:release['urls']}
    else:
        project=_pypi_json('https://pypi.org/pypi/'+urllib.parse.quote(req.name,safe='')+'/json')
        releases=project.get('releases')
        if not isinstance(releases,dict):raise RuntimeError('PyPI project has no releases: '+req.name)
    candidates=[]
    for text,files in releases.items():
        try:version=Version(text)
        except InvalidVersion:continue
        if req.specifier and not req.specifier.contains(version,prereleases=None):continue
        if any(spec and not spec.contains(version,prereleases=None) for spec in constraint_specs):continue
        if not isinstance(files,list):continue
        source=[]
        for item in files:
            if (not isinstance(item,dict) or item.get('packagetype')!='sdist'
                    or item.get('yanked') is True and exact_text is None):continue
            digests=item.get('digests') or {};sha=str(digests.get('sha256',''))
            if not SHA.fullmatch(sha):continue
            requires_python=item.get('requires_python')
            if requires_python is not None and requires_python != '':
                if not _requires_python_compatible(requires_python,target):continue
            url=item.get('url')
            if not isinstance(url,str) or urllib.parse.urlsplit(url).hostname!='files.pythonhosted.org':continue
            filename=str(item.get('filename') or '')
            rank=0 if filename.endswith('.tar.gz') else 1 if filename.endswith('.zip') else 2
            source.append((rank,filename,item))
        if source:
            source.sort(key=lambda x:(x[0],x[1]))
            candidates.append((version,text,source[0][2]))
    if not candidates:
        raise RuntimeError('no compatible hash-addressed source distribution: '+requirement)
    combined=SpecifierSet(','.join(str(spec) for spec in [req.specifier,*constraint_specs] if str(spec)))
    admitted=set(combined.filter([row[0] for row in candidates],prereleases=None))
    candidates=[row for row in candidates if row[0] in admitted]
    if not candidates:raise RuntimeError('no compatible source version after prerelease policy: '+requirement)
    # Pool reuse has priority over choosing another version. Candidate rows
    # already satisfy the complete requirement/constraint/target-Python
    # intersection. If several compatible versions are cached, reuse the newest
    # cached one deterministically.
    candidates.sort(key=lambda row:row[0])
    cached_versions=set()
    for text in _cached_python_versions(pool,req.name):
        try:cached_versions.add(Version(text))
        except InvalidVersion:continue
    cached=[row for row in candidates if row[0] in cached_versions]
    if cached:
        selected=cached[-1]
    else:
        # Match pip's normal preference: an unpinned range, including ``>=X``,
        # selects the newest compatible non-yanked release.  Treating ``>=X`` as
        # a minimum-version preference causes pathological version ladders when
        # sibling requirements constrain the same transitive dependencies.
        selected=candidates[-1]
    _,version_text,item=selected
    return req,version_text,item


def _source_archive_files(path, filename):
    """Read only small root metadata/requirements files from a pinned source archive."""
    import tarfile
    import zipfile
    wanted={'PKG-INFO','setup.py','setup.cfg','pyproject.toml'}
    result={}; roots=set(); paths=set(); total=0
    def validate_name(name):
        from pathlib import PurePosixPath
        rel=PurePosixPath(name)
        if (not name or '\\' in name or '\x00' in name or rel.is_absolute()
                or '..' in rel.parts or name.rstrip('/')!=rel.as_posix()):
            raise RuntimeError('unsafe source archive path')
        return rel
    def accept(rel,size):
        if len(rel.parts)<2:return False
        name=rel.name
        selected=((len(rel.parts)==2 and name in wanted) or
                  (name.lower().endswith('.txt') and re.fullmatch(r'[A-Za-z0-9_.-]*(?:requirements?|requires?)[A-Za-z0-9_.-]*\.txt',name,re.I)))
        if selected and size>2*1024*1024:
            raise RuntimeError('source metadata file exceeds security limit')
        return bool(selected)
    def keep(rel,data):
        nonlocal total
        relative='/'.join(rel.parts[1:])
        if relative in result or rel.parts[0] in roots and rel.as_posix() in paths:
            raise RuntimeError('duplicate source archive metadata')
        roots.add(rel.parts[0]);paths.add(rel.as_posix())
        if len(roots)!=1:raise RuntimeError('ambiguous source archive metadata roots')
        total+=len(data)
        if total>MAX_SOURCE:raise RuntimeError('source archive metadata exceeds security limit')
        result[relative]=data
    if filename.endswith(('.tar.gz','.tar.bz2','.tar.xz','.tgz')):
        with tarfile.open(path,'r:*') as archive:
            for member in archive:
                rel=validate_name(member.name)
                if not accept(rel,member.size):continue
                if not member.isfile():raise RuntimeError('source metadata is not a regular file')
                stream=archive.extractfile(member)
                if stream is not None:keep(rel,stream.read(2*1024*1024+1))
    elif filename.endswith('.zip'):
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                name=info.filename;rel=validate_name(name)
                if not accept(rel,info.file_size):continue
                if stat.S_ISLNK(info.external_attr>>16):raise RuntimeError('source metadata is a symlink')
                keep(rel,archive.read(info))
    else:raise RuntimeError('unsupported source archive: '+filename)
    return result


def _sdist_pyproject_requirements(source, *, extras=()):
    """Read declarative build/runtime requirements without invoking a backend."""
    try:data=tomllib.loads(source)
    except (TypeError,tomllib.TOMLDecodeError) as exc:
        raise RuntimeError('invalid source pyproject.toml') from exc
    result=set();issues=[]
    build=data.get('build-system',{})
    if build:
        rows=build.get('requires',[])
        if not isinstance(rows,list) or not all(isinstance(item,str) for item in rows):
            raise RuntimeError('source build-system.requires is not a string list')
        result.update(rows)
    project=data.get('project',{})
    if isinstance(project,dict):
        rows=project.get('dependencies',[])
        if rows:
            if not isinstance(rows,list) or not all(isinstance(item,str) for item in rows):
                raise RuntimeError('source project.dependencies is not a string list')
            result.update(rows)
        dynamic=project.get('dynamic',[])
        if isinstance(dynamic,list) and 'dependencies' in dynamic:
            issues.append('dynamic PEP621 dependencies')
        optional=project.get('optional-dependencies',{})
        if isinstance(optional,dict):
            for group in extras:
                rows=optional.get(group,[])
                if rows and (not isinstance(rows,list) or not all(isinstance(item,str) for item in rows)):
                    raise RuntimeError('source optional dependency group is invalid: '+str(group))
                result.update(rows or [])
    return result,issues


def acquire_source_distribution(pool, requirement, plan_key, target, *, constraints=()):
    """Acquire one compatible PyPI sdist and inspect only non-executing metadata."""
    import email.parser
    target=_coerce_target(target)
    req,selected,item=_select_source_release(pool,requirement,target,constraints)
    version_url='https://pypi.org/pypi/'+urllib.parse.quote(req.name,safe='')+'/'+urllib.parse.quote(selected,safe='')+'/json'
    metadata=_pypi_json(version_url)
    urls=metadata.get('urls') or []
    expected_sha=str((item.get('digests') or {}).get('sha256',''))
    exact=[row for row in urls if isinstance(row,dict) and row.get('packagetype')=='sdist'
           and str((row.get('digests') or {}).get('sha256',''))==expected_sha]
    if not exact:raise RuntimeError('selected PyPI source disappeared: '+requirement)
    source_item=sorted(exact,key=lambda row:str(row.get('filename','')))[0]
    url=source_item.get('url');filename=str(source_item.get('filename') or '')
    if urllib.parse.urlsplit(str(url)).hostname!='files.pythonhosted.org':
        raise RuntimeError('untrusted PyPI source archive host: '+str(url))
    sha=pool.download(url,'python-source',plan_key,sha=expected_sha)
    source=pool.objects/sha[:2]/sha
    candidates=_source_archive_files(source,filename)
    requirements=set();provides_extra=set();dynamic_issues=[]
    authoritative=False
    if 'PKG-INFO' in candidates:
        _name,_version,embedded_requirements,embedded_extras=_core_metadata_fields(
            candidates['PKG-INFO'],expected_name=req.name,expected_version=selected,target=target)
        parsed=email.parser.Parser().parsestr(candidates['PKG-INFO'].decode('utf-8'),headersonly=True)
        metadata_version=tuple(int(part) for part in parsed['Metadata-Version'].split('.'))
        dynamic={field.lower() for field in parsed.get_all('Dynamic',[])}
        if dynamic & {'requires-dist','requires-python','provides-extra'}:
            dynamic_issues.append('dynamic sdist dependency metadata')
        authoritative=metadata_version>=(2,2) and not dynamic_issues
        if authoritative:
            requirements.update(embedded_requirements)
            provides_extra.update(embedded_extras)
    try:text_files={name:data.decode('utf-8') for name,data in candidates.items()}
    except UnicodeDecodeError as exc:raise RuntimeError('source metadata is not valid UTF-8') from exc
    def get_file(name,required=False):
        name=str(name).removeprefix('./')
        if not name or Path(name).is_absolute() or '..' in Path(name).parts or '\\' in name:
            raise RuntimeError('unsafe sdist metadata file reference')
        value=text_files.get(name)
        if value is None and required:raise RuntimeError('missing sdist dependency file: '+name)
        return value
    if 'pyproject.toml' in text_files:
        deps,issues=_sdist_pyproject_requirements(text_files['pyproject.toml'],extras=set(req.extras))
        requirements.update(deps);dynamic_issues.extend(issues)
    if 'setup.cfg' in text_files:
        deps,issues=setup_cfg_static(text_files['setup.cfg'],extras=set(req.extras))
        if issues:raise RuntimeError('invalid source setup.cfg: '+repr(issues))
        requirements.update(deps)
    if 'setup.py' in text_files and not authoritative:
        deps,remote,issues=setup_requirements_from_sources(
            text_files['setup.py'],get_file,extras=set(req.extras),python_version=target.python_full_version)
        if remote:raise RuntimeError('sdist setup.py contains VCS dependency: '+requirement)
        requirements.update(deps);dynamic_issues.extend(issues)
    if not authoritative and 'setup.py' not in text_files and 'setup.cfg' not in text_files:
        project=tomllib.loads(text_files.get('pyproject.toml','')).get('project')
        if not isinstance(project,dict) or 'dependencies' not in project:
            dynamic_issues.append('source runtime dependencies are not statically established')
    if not authoritative and not ({'setup.py','setup.cfg','pyproject.toml'} & text_files.keys()):
        dynamic_issues.append('legacy sdist does not establish complete dependency metadata')
    if dynamic_issues:
        raise RuntimeError('source metadata requires isolated target evaluation: '+requirement+': '+'; '.join(dynamic_issues))
    clean=set()
    for row in sorted(requirements):
        if not isinstance(row,str):raise RuntimeError('non-string source dependency: '+requirement)
        clean.add(normalize_legacy_source_requirement(row))
    extras=sorted(x for x in provides_extra|set(req.extras) if isinstance(x,str) and re.fullmatch(r'[A-Za-z0-9_.-]+',x))
    if not clean and not ({'setup.py','PKG-INFO','setup.cfg','pyproject.toml'}&text_files.keys()):
        raise RuntimeError('source archive has no inspectable dependency metadata')
    return {'name':req.name,'version':selected,'requested':requirement,
            'filename':filename,'url':url,'sha256':sha,'requirements':sorted(clean),
            'provides_extra':extras,'metadata_mode':'static-core-metadata'}


def acquire_pinned_sdist(pool, requirement, plan_key, python_version, *, constraints=()):
    """Backward-compatible exact-pin wrapper around the generic source resolver."""
    Requirement,_,_,_,_=_packaging_symbols()
    try:req=Requirement(requirement)
    except Exception as exc:raise RuntimeError('invalid pinned source requirement: '+requirement) from exc
    if len(list(req.specifier))!=1 or not str(req.specifier).startswith('==') or '*' in str(req.specifier):
        raise RuntimeError('sdist fallback requires an exact pinned version: '+requirement)
    return acquire_source_distribution(pool,requirement,plan_key,python_version,constraints=constraints)


PIP_PLAN_SCHEMA = 22
_NATIVE_STAGE = None
PIP_RESOLVER_POLICY = 'mandatory-native-rust-solver-v2-global-shared-artifacts'


def _pip_worker_controls():
    """CPU quota, cpuset, available memory and I/O concurrency are separate."""
    io_workers=_acquisition_workers()
    try:
        cpu_capacity=len(os.sched_getaffinity(0))
    except OSError as exc:
        raise RuntimeError('CPU affinity unavailable for Rust graph solvers') from exc
    if cpu_capacity < 1:
        raise RuntimeError('empty CPU affinity for Rust graph solvers')
    policy_path=Path(__file__).resolve().parents[1]/'config/preparation.toml'
    if policy_path.is_symlink() or not policy_path.is_file():
        raise RuntimeError('missing versioned Rust solver resource policy')
    with policy_path.open('rb') as stream:
        policy=tomllib.load(stream)
    worker_mb=policy['acquisition'].get('pip_solver_worker_memory_mb')
    if type(worker_mb) is not int or worker_mb < 1:
        raise RuntimeError('invalid versioned Rust solver memory policy')
    info=Path('/proc/meminfo').read_text().splitlines()
    available=[int(line.split()[1])*1024 for line in info if line.startswith('MemAvailable:')]
    if len(available)!=1 or available[0] < 1:
        raise RuntimeError('kernel MemAvailable is unavailable')
    free_memory=available[0]
    # Compute restrictions from the actual process cgroup and *all* ancestors.
    scope=next((line.partition('::')[2] for line in Path('/proc/self/cgroup').read_text().splitlines()
                if line.startswith('0::')),None)
    if scope is not None:
        root=Path('/sys/fs/cgroup')
        current=root/scope.lstrip('/')
        while True:
            max_cpu=current/'cpu.max'
            if max_cpu.is_file():
                quota=max_cpu.read_text().split()
                if len(quota)!=2:raise RuntimeError('invalid cgroup CPU quota')
                if quota[0]!='max':
                    q,p=map(int,quota)
                    if q<=0 or p<=0:raise RuntimeError('invalid cgroup CPU quota')
                    cpu_capacity=min(cpu_capacity,max(1,(q+p-1)//p))
            max_mem=current/'memory.max'
            if max_mem.is_file():
                limit=max_mem.read_text().strip()
                if limit!='max':
                    used=int((current/'memory.current').read_text().strip())
                    free_memory=min(free_memory,max(0,int(limit)-used))
            if current==root:break
            if current==current.parent or not current.is_relative_to(root):
                raise RuntimeError('invalid cgroup resource ancestry')
            current=current.parent
    if free_memory < worker_mb*1048576:
        raise RuntimeError(f'insufficient verified memory budget for one Rust Pip solver worker: '
                           f'available={free_memory / 1048576:.2f} MiB, required={worker_mb} MiB')
    memory_capacity=free_memory//(worker_mb*1048576)
    return min(cpu_capacity,memory_capacity),io_workers


def _metadata_prefetch_width(closure_workers,metadata_workers):
    """Fairly divide global metadata capacity across active closure workers."""
    if type(closure_workers) is not int or closure_workers<1 or type(metadata_workers) is not int or metadata_workers<1:
        raise RuntimeError('invalid Pip worker capacity')
    return max(1,(metadata_workers+closure_workers-1)//closure_workers)


class _PriorityMetadataExecutor(concurrent.futures.Executor):
    """Work-conserving shared metadata pool with priority for pending work.

    Ordinary domain checks, required source metadata and materialization
    outrank queued speculative probes. All slots remain usable for prefetch
    when no required work is waiting. Running builds are never preempted.
    A speculative future is promoted, not resubmitted, when Rust requests it.
    """

    def __init__(self, max_workers):
        if type(max_workers) is not int or max_workers < 1:
            raise ValueError('invalid priority metadata worker capacity')
        self._condition = threading.Condition()
        self._jobs = []
        self._pending = {}
        self._active = {}
        self._order = 0
        self._shutdown = False
        self._threads = []
        try:
            for index in range(max_workers):
                thread = threading.Thread(target=self._worker, daemon=True,
                                          name='verified-pypi-metadata-' + str(index))
                thread.start()
                self._threads.append(thread)
        except BaseException:
            self.shutdown(wait=True, cancel_futures=True)
            raise

    def _enqueue(self, priority, fn, args, kwargs):
        future = _OwnedFuture(executor=self)
        with self._condition:
            if self._shutdown:
                raise RuntimeError('cannot submit to shutdown metadata executor')
            order = self._order
            self._order += 1
            self._pending[future] = (priority, order, 0, fn, args, kwargs)
            heapq.heappush(self._jobs, (priority, order, 0, future))
            self._condition.notify()
        return future

    def submit(self, fn, /, *args, **kwargs):
        return self._enqueue(0, fn, args, kwargs)

    def submit_speculative(self, fn, /, *args, **kwargs):
        return self._enqueue(1, fn, args, kwargs)

    def promote(self, future):
        """Elevate an already queued prefetch without executing it twice."""
        with self._condition:
            item = self._pending.get(future)
            if item is None or item[0] == 0 or future.cancelled():
                return
            _priority, order, generation, fn, args, kwargs = item
            generation += 1
            self._pending[future] = (0, order, generation, fn, args, kwargs)
            heapq.heappush(self._jobs, (0, order, generation, future))
            self._condition.notify()

    def snapshot(self):
        """Bounded, read-only queue/worker counts for timeout diagnostics."""
        with self._condition:
            return {
                'workers': len(self._threads),
                'running': len(self._active),
                'running_required': sum(priority == 0 for priority in self._active.values()),
                'running_speculative': sum(priority == 1 for priority in self._active.values()),
                'queued': len(self._pending),
                'queued_required': sum(row[0] == 0 for row in self._pending.values()),
                'queued_speculative': sum(row[0] == 1 for row in self._pending.values()),
            }

    def _worker(self):
        thread = threading.current_thread()
        actor = _actor(thread, register=True)
        while True:
            with self._condition:
                while not self._jobs and not self._shutdown:
                    self._condition.wait(timeout=_conda_progress_interval())
                if not self._jobs:
                    return
                _priority, _order, generation, future = heapq.heappop(self._jobs)
                item = self._pending.get(future)
                if item is None or item[2] != generation:
                    continue  # Stale priority entry after promotion.
                self._pending.pop(future)
                _priority, _order, _generation, fn, args, kwargs = item
            if not future.set_running_or_notify_cancel():
                continue
            future.producer = thread
            with _OPERATION_ACTORS_LOCK:
                actor.changed = time.monotonic()
            with self._condition:
                self._active[threading.get_ident()] = _priority
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:
                future.set_exception(exc)
            else:
                future.set_result(result)
            finally:
                with self._condition:
                    self._active.pop(threading.get_ident())
                with _OPERATION_ACTORS_LOCK:
                    actor.changed = time.monotonic()

    def _exit_deadline(self, thread, shutdown_started, idle_limit, active):
        if thread.ident not in active:
            actor = _actor(thread)
            with _OPERATION_ACTORS_LOCK:
                last = max(shutdown_started, actor.changed) if actor is not None else shutdown_started
            return last + idle_limit
        with _FUTURE_WAITS_LOCK:
            thread, completion = _verify_future_producer(_FUTURE_WAITS.get(thread), thread)
        actor = _actor(thread)
        with _OPERATION_ACTORS_LOCK:
            if actor is not None:
                last = max(actor.changed, completion) if completion is not None else actor.changed
                return min(actor.active.values(), default=last + idle_limit)
        return shutdown_started + idle_limit

    def shutdown(self, wait=True, *, cancel_futures=False):
        cancelled = ()
        with self._condition:
            self._shutdown = True
            if cancel_futures:
                cancelled = tuple(self._pending)
                self._pending.clear()
                self._jobs.clear()
            self._condition.notify_all()
        # Future callbacks may submit more work; never run them under the
        # scheduling lock, including during exception-path shutdown.
        for future in cancelled:
            future.cancel()
        if wait:
            cadence = _conda_progress_interval()
            idle_limit = _unregistered_work_timeout()
            started = time.monotonic()
            while alive := [thread for thread in self._threads if thread.is_alive()]:
                with self._condition:
                    active = frozenset(self._active)
                try:
                    deadline = min(self._exit_deadline(thread, started, idle_limit, active)
                                   for thread in alive)
                except RuntimeError as exc:
                    self.shutdown(wait=False, cancel_futures=True)
                    raise RuntimeError('cannot verify metadata worker ownership during shutdown') from exc
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    # Let the acquisition process unwind. Fossil reaps its private
                    # cgroup before handling the failed stage.
                    names = ', '.join(thread.name for thread in alive)
                    self.shutdown(wait=False, cancel_futures=True)
                    raise TimeoutError('metadata workers exceeded their shutdown deadline: ' + names)
                alive[0].join(timeout=min(cadence, remaining))
            with self._condition:
                if self._pending or self._active:
                    raise RuntimeError('metadata workers exited with unresolved work')


class _ResolverActivity:
    """Grow per-closure prefetch automatically as the resolver batch drains."""
    def __init__(self,metadata_workers):
        if type(metadata_workers) is not int or metadata_workers<1:
            raise RuntimeError('invalid Pip metadata worker capacity')
        self.metadata_workers=metadata_workers;self.active=0;self.lock=threading.Lock()
    def enter(self):
        with self.lock:self.active+=1
    def leave(self):
        with self.lock:
            if self.active<1:raise RuntimeError('Pip resolver activity underflow')
            self.active-=1
    def width(self):
        with self.lock:active=max(1,self.active)
        return max(1,(self.metadata_workers+active-1)//active)


def _target_fingerprint(target):
    target=_coerce_target(target)
    return hashlib.sha256(json.dumps(target.as_dict(),sort_keys=True,separators=(',',':')).encode()).hexdigest()


def _canonical_pip_preferences(values):
    """Validated, stable target-local preferences. Never impose them as constraints."""
    if values is None or values == {}:
        return {}
    if not isinstance(values, dict):
        raise ValueError('invalid pip preference mapping')
    _, _, Version, InvalidVersion, _ = _packaging_symbols()
    clean = {}
    for name, versions in sorted(values.items()):
        if (not isinstance(name, str) or name != _normalized_package_name(name)
                or not isinstance(versions, (tuple, list)) or not versions):
            raise ValueError('invalid pip preferred project/version sequence')
        checked = []
        for raw in versions:
            if not isinstance(raw, str) or not raw:
                raise ValueError('invalid preferred release identity')
            try:
                version = str(Version(raw))
            except InvalidVersion as exc:
                raise ValueError('invalid preferred PEP 440 version') from exc
            if version not in checked:
                checked.append(version)
        clean[name] = checked
    return clean


def pip_group_key(target, reqs, constraints=(), no_deps=False, *, preferred_versions=None):
    """Identity of a logical solve, including exact target and resolver policy."""
    return _pip_group_key(target, reqs, constraints, no_deps, preferred_versions,
                          _resolver_runtime_identity())


def _pip_group_key(target, reqs, constraints, no_deps, preferred_versions, runtime):
    target = _coerce_target(target)
    payload={'schema':PIP_PLAN_SCHEMA,'resolver':PIP_RESOLVER_POLICY,'runtime':runtime,
             'target':target.as_dict(),'requirements':sorted(set(reqs)),
             'constraints':sorted(set(constraints)),'no_deps':bool(no_deps),
             'preferred_versions':_canonical_pip_preferences(preferred_versions)}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:20]


def _plan_group_key(plan, runtime=None):
    return _pip_group_key(plan['target'], plan['requested'], plan['constraints'], plan['no_deps'],
                          plan.get('preferred_versions'), _resolver_runtime_identity() if runtime is None else runtime)


def _target_native_inputs(native_inputs, target):
    if isinstance(native_inputs, dict):
        return native_inputs['targets'][_target_fingerprint(target)]
    return native_inputs


def _pip_runtime(packages, native_inputs, target=None, *, resolver_runtime=None):
    runtime = _resolver_runtime_identity() if resolver_runtime is None else resolver_runtime
    if native_inputs is not None and any(row['kind'] == 'sdist' for row in packages):
        return {**runtime, 'target_metadata_os_sha256': _target_native_inputs(native_inputs, target)}
    return runtime


def _pip_graph_inputs(packages, native_inputs):
    # PEP 643 dependency fields and hashed wheel metadata are independent of
    # installed APT packages. Build hooks still require separate target proof.
    return native_inputs if any(row['kind'] == 'sdist' and row.get('_verified_static_sdist') is not True
                               for row in packages) else None


@functools.lru_cache(maxsize=1)
def _resolver_runtime_identity():
    import packaging
    # Source identity is identical on Acer and Fossil. The actual executable is
    # separately sealed on Fossil and checked by the mandatory Rust bridge.
    root = Path(__file__).resolve().parents[1]
    source_files = ('rust/verified-resolver/Cargo.toml',
                    'rust/verified-resolver/Cargo.lock',
                    'rust/verified-resolver/src/main.rs',
                    'scripts/verified_resolver_bridge.py',
                    'scripts/native_guest_execution.py',
                    'scripts/native_guest_broker.py',
                    'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/guest_runtime.py',
                    'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/os_packages.py',
                    'infra/workstation/image/apt_downloads.py')
    return {'packaging': packaging.__version__,
            'python': '.'.join(map(str, sys.version_info[:3])),
            'target_metadata_os_sha256': None,
            'native_solver_source_sha256': {
                relative: digest(root / relative) for relative in source_files}}


@functools.lru_cache(maxsize=1)
def _native_pip_stall_timeout():
    """Read the versioned inactivity limit for one Pip process."""
    path = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing staged native pip timeout policy')
    with path.open('rb') as stream:
        policy = tomllib.load(stream).get('acquisition')
    if not isinstance(policy, dict):
        raise RuntimeError('invalid native pip acquisition controls')
    stall = policy.get('pip_stall_timeout_seconds')
    if type(stall) is not int or not 1 <= stall <= _operation_timeout():
        raise RuntimeError('invalid native Pip stall timeout')
    return stall


# Native pip is responsible for PyPI resolution; the surrounding pipeline still
# owns immutable source selection, SHA-256 CAS, manifests and task provenance.
_NATIVE_POOL_LOCK = threading.RLock()


@functools.lru_cache(maxsize=1)
def _native_guest_module():
    path = Path(__file__).resolve().with_name('native_guest_execution.py')
    spec = importlib.util.spec_from_file_location('pool_native_guest_execution', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _native_pool_runtime(pool):
    """Host exchange scratch; all package tools run in the broker's guest."""
    with _bounded_lock(_NATIVE_POOL_LOCK):
        runtime = getattr(pool, '_native_runtime', None)
        if runtime is not None:
            return runtime
        if not isinstance(getattr(pool, 'conda_lock', None), dict):
            raise RuntimeError('native resolver needs the validated locked Conda transactions')
        client = getattr(pool, 'native_guest', None)
        if client is None:
            raise RuntimeError('native metadata requires the broker-owned target guest')
        temporary = tempfile.TemporaryDirectory(prefix='.native-pip-', dir=pool.stage)
        root = Path(temporary.name)
        home = root / 'home'
        home.mkdir(mode=0o700)
        # CacheControl's HTTP response cache is disposable, but must survive
        # interrupted acquisition attempts. Its contents are never published as
        # dependency artifacts: successful installs still require PyPI SHA-256.
        pip_cache = pool.stage / 'pip-http-cache'
        if pip_cache.is_symlink() or (pip_cache.exists() and not pip_cache.is_dir()):
            raise RuntimeError('unsafe persistent native pip HTTP cache')
        pip_cache.mkdir(mode=0o700, exist_ok=True)
        npm_configs = {name: root / ('npm-' + name + '.conf') for name in ('user', 'global')}
        for path in npm_configs.values():
            write_new(path, b'')
        environ = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'HOME': str(home), 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1',
            'PIP_CONFIG_FILE': '/dev/null', 'PIP_DISABLE_PIP_VERSION_CHECK': '1',
            'PIP_NO_INPUT': '1', 'PIP_INDEX_URL': 'https://pypi.org/simple',
            'PIP_CACHE_DIR': str(pip_cache),
            'CONDARC': '/dev/null', 'CONDA_PKGS_DIRS': str(client.local / 'conda-pkgs'),
            'CONDA_OFFLINE': 'true', 'CONDA_NO_PLUGINS': 'true', 'CONDA_SOLVER': 'classic',
            'CONDA_ENVS_DIRS': str(client.local / 'envs'),
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0',
            'NPM_CONFIG_USERCONFIG': str(npm_configs['user']),
            'NPM_CONFIG_GLOBALCONFIG': str(npm_configs['global']),
        }
        native = {'context': temporary, 'root': root, 'env': environ,
                  'guest_client': client, 'guest_local': client.local,
                  '_pip_byte_progress': _NativePipByteProgress(_conda_progress_interval()),
                  'prefixes': {}, 'bootstrapped': False,
                  'submodule_lock': threading.RLock(),
                  'conda_install_lock': _OwnedLock(), 'apt_install_lock': _OwnedLock()}
        pool._native_runtime = native
        return native


def _native_seed_wheelhouse(pool, runtime):
    """Expose only SHA-verified wheels from successful previous pip plans.

    Native pip still chooses its own candidates from PyPI and --find-links;
    this is an exact local copy of a previously authenticated artifact, not
    a substituted version or an invented source URL.
    """
    with _bounded_lock(_NATIVE_POOL_LOCK):
        folder = runtime['root'] / 'wheelhouse'
        folder.mkdir(exist_ok=True)
        seen = runtime.setdefault('wheelhouse_indexed_plans', set())
        indexed = runtime.setdefault('wheelhouse_records', {})
        for checkpoint in sorted((pool.stage / 'metadata').glob('pip-plan-*.json')):
            if checkpoint.is_symlink() or not checkpoint.is_file():
                raise RuntimeError('unsafe native wheelhouse checkpoint path')
            if checkpoint.name in seen:
                continue
            key = checkpoint.name[len('pip-plan-'):-len('.json')]
            plan = json.loads(checkpoint.read_bytes())
            if plan.get('optional_failed'):
                seen.add(checkpoint.name)
                continue
            # This validates the checkpoint tree, solver identity, and every
            # pinned source/artifact record before any wheel is offered to pip.
            records = _read_pip_plan_tree(pool.stage, key, native_inputs=getattr(pool, 'native_inputs', None))
            for record in records.values():
                for artifact in record['packages']:
                    if artifact['kind'] != 'wheel':
                        continue
                    filename, sha, url = (artifact.get('filename'), artifact.get('sha256'),
                                          artifact.get('url'))
                    if (not isinstance(filename, str) or Path(filename).name != filename
                            or not filename.endswith('.whl') or not SHA.fullmatch(str(sha))
                            or not isinstance(url, str)):
                        raise RuntimeError('invalid reusable native pip wheel')
                    origin = urllib.parse.urlsplit(url)
                    if (origin.scheme != 'https' or origin.hostname != 'files.pythonhosted.org'
                            or origin.username or origin.password or origin.fragment
                            or urllib.parse.unquote(origin.path.rsplit('/', 1)[-1]) != filename):
                        raise RuntimeError('untrusted reusable native pip wheel URL')
                    identity = (sha, url, bool(artifact.get('yanked', False)))
                    prior = indexed.get(filename)
                    if prior is not None and prior[:2] != identity[:2]:
                        raise RuntimeError('ambiguous same-name native pip wheel artifact: ' + filename)
                    indexed[filename] = (sha, url, bool(identity[2] or (prior[2] if prior else False)))
                    pool.link_verified_object(sha, folder / filename)
            seen.add(checkpoint.name)
        return folder


def _native_report_origin(pool, runtime, reported_url, sha):
    """Normalize an authenticated PyPI HTTPS URL or a verified local wheel."""
    parsed = urllib.parse.urlsplit(reported_url)
    if parsed.scheme == 'https' and parsed.hostname == 'files.pythonhosted.org':
        if parsed.username or parsed.password or parsed.fragment:
            raise RuntimeError('native pip reported an unsafe PyPI artifact URL')
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                       parsed.query, '')), False
    if parsed.scheme != 'file' or parsed.netloc or parsed.query or parsed.fragment:
        raise RuntimeError('native pip plan has unpinned/non-PyPI artifact: ' + reported_url)
    path = Path(urllib.parse.unquote(parsed.path))
    wheelhouse = runtime['root'] / 'wheelhouse'
    if path.parent != wheelhouse or path.is_symlink() or not path.is_file():
        raise RuntimeError('native pip selected an untrusted local distribution')
    expected = runtime.get('wheelhouse_records', {}).get(path.name)
    if expected is None or expected[0] != sha:
        raise RuntimeError('native pip local wheel lacks exact verified PyPI identity')
    source = pool.objects / sha[:2] / sha
    if not path.samefile(source):
        raise RuntimeError('native pip local wheel differs from SHA-verified CAS object')
    pool.verify_object(sha)
    return expected[1], expected[2]


class _NativePipByteProgress:
    """One terminal line for concurrent pip transfers, with real byte denominators.

    Pip's documented raw progress reports actual CURRENT and TOTAL bytes for
    individual downloads; TOTAL=0 means the server did not supply a size.
    Unknown future downloads make a global fetch percentage mathematically
    unavailable. Therefore the bar is strictly for one currently observed file.
    """
    _line = re.compile(rb'Progress ([0-9]+) of ([0-9]+)\s*\Z')

    def __init__(self, interval):
        if type(interval) is not int or interval < 1:
            raise RuntimeError('invalid Pip byte progress interval')
        self.interval = interval
        self.lock = threading.Lock()
        self.active = {}
        self.transferred = 0
        self.sample_bytes = 0
        self.sample_time = time.monotonic()
        self.stop_event = threading.Event()
        self.thread = None

    def begin(self, identity):
        with self.lock:
            if identity in self.active:
                raise RuntimeError('duplicate pip progress identity')
            self.active[identity] = {'current': 0, 'total': 0, 'seen': False}
            if self.thread is None:
                self.thread = threading.Thread(target=self._monitor, daemon=True,
                                               name='native-pip-byte-progress')
                self.thread.start()

    def observe(self, identity, line):
        match = self._line.fullmatch(line.strip())
        if match is None:
            return False
        current, total = map(int, match.groups())
        with self.lock:
            state = self.active[identity]
            previous = state['current'] if state['seen'] else 0
            # A smaller current count starts a NEW file, not negative bytes.
            delta = current if state['seen'] and current < previous else max(0, current - previous)
            self.transferred += delta
            state.update(current=current, total=total, seen=True)
        return True

    def snapshot(self):
        """Return immutable byte counters; never invent a global total."""
        with self.lock:
            observed = [
                (identity, row['current'], row['total'])
                for identity, row in self.active.items() if row['seen']
            ]
            known = [item for item in observed if item[2] > 0 and item[1] <= item[2]]
            # Show the largest currently observable transfer; no task-count weighting.
            selected = max(known, key=lambda row: (row[2], row[1], row[0])) if known else None
            return {'bytes': self.transferred, 'jobs': len(self.active),
                    'observed': len(observed), 'file': selected}

    def _render(self):
        now = time.monotonic()
        with self.lock:
            delta_time = now - self.sample_time
            speed = ((self.transferred - self.sample_bytes) / delta_time
                     if delta_time > 0 else 0.0)
            self.sample_time = now
            self.sample_bytes = self.transferred
        state = self.snapshot()
        prefix = ('[pool] Pip transfers: %.1f MiB observed | %.2f MiB/s | %d pip active | '
                  % (state['bytes'] / 1048576, speed / 1048576, state['jobs']))
        return prefix + 'download size unknown (no global percent)'

    def _monitor(self):
        while not self.stop_event.wait(self.interval):
            with self.lock:
                running = bool(self.active)
            if running:
                if _POOL_PROGRESS is not None:
                    _POOL_PROGRESS.pip_update(self.snapshot())
                else:
                    print('\r\x1b[K' + self._render(), end='', flush=True)

    def end(self, identity):
        with self.lock:
            if identity not in self.active:
                raise RuntimeError('unknown pip progress identity')
            self.active.pop(identity)
            remaining = bool(self.active)
        if not remaining:
            if _POOL_PROGRESS is not None:
                _POOL_PROGRESS.pip_update(self.snapshot())
            else:
                print('\r\x1b[K' + self._render(), flush=True)

    def close(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=_conda_progress_interval())
            if self.thread.is_alive():
                raise TimeoutError('Pip progress monitor did not stop within its configured interval')


def _native_process_tree_snapshot(root_pid):
    """Capture observed Linux process state before a timed-out pip group is killed."""
    observed = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            line = (entry / 'stat').read_text()
            fields = line.rsplit(') ', 1)[1].split()
            pid = int(entry.name)
            row = {'pid': pid, 'ppid': int(fields[1]), 'state': fields[0],
                   'pgid': int(fields[2]), 'session': int(fields[3]),
                   'start_ticks': int(fields[19]),
                   'cpu_ticks': int(fields[11]) + int(fields[12]),
                   'reaped_cpu_ticks': int(fields[13]) + int(fields[14])}
        except (OSError, IndexError, ValueError):
            continue  # The process exited while procfs was being sampled.
        observed[pid] = row
    selected = {root_pid} | {pid for pid, row in observed.items()
                             if row['pgid'] == root_pid and row['session'] == root_pid}
    while True:
        children = {pid for pid, row in observed.items() if row['ppid'] in selected}
        extended = selected | children
        if extended == selected:
            break
        selected = extended
    results = []
    for pid in sorted(selected):
        if pid not in observed:
            continue
        row = observed[pid]
        path = Path('/proc') / str(pid)
        try:
            row['command'] = (path / 'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace').strip()
        except OSError as exc:
            row['command_read_error'] = str(exc)
        try:
            row['wait_channel'] = (path / 'wchan').read_text().strip()
        except OSError as exc:
            row['wait_channel_read_error'] = str(exc)
        try:
            values = {}
            for line in (path / 'io').read_text().splitlines():
                key, separator, value = line.partition(':')
                if separator and key in ('rchar', 'wchar', 'read_bytes', 'write_bytes'):
                    values[key] = int(value.strip())
            row.update(values)
        except (OSError, ValueError) as exc:
            row['io_read_error'] = str(exc)
        results.append(row)
    return results


def _stop_native_process_group(process, *, cleanup_limit, cadence):
    deadline = time.monotonic() + cleanup_limit
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=max(0, deadline - time.monotonic()))
    while any(row['state'] != 'Z' for row in _native_process_tree_snapshot(process.pid)):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('native process group remained active after SIGKILL')
        time.sleep(min(remaining, cadence))


def _native_process_activity(before, after, sample_seconds):
    """Report actual deltas only for process identities present at both samples."""
    previous = {(row['pid'], row['start_ticks']): row for row in before}
    ticks_per_second = os.sysconf('SC_CLK_TCK')
    result = []
    for row in after:
        prior = previous.get((row['pid'], row['start_ticks']))
        if prior is None:
            continue
        item = {'pid': row['pid'], 'sample_seconds': sample_seconds,
                'cpu_seconds': (row['cpu_ticks'] - prior['cpu_ticks']) / ticks_per_second,
                'reaped_cpu_seconds': (row['reaped_cpu_ticks'] - prior['reaped_cpu_ticks']) / ticks_per_second}
        for name in ('rchar', 'wchar', 'read_bytes', 'write_bytes'):
            if name in row and name in prior:
                item[name + '_delta'] = row[name] - prior[name]
        result.append(item)
    return result


def _native_backend_is_executing(activity):
    """Distinguish a working build process from a sleeping one, not progress.

    The full command deadline remains mandatory even for a CPU-bound loop.
    """
    return any(row.get('cpu_seconds', 0) > 0 or row.get('reaped_cpu_seconds', 0) > 0
               or row.get('read_bytes_delta', 0) > 0
               or row.get('write_bytes_delta', 0) > 0 for row in activity)


# GPT_TRACE_ELEMENTARY_CONDA_PEP517_DEADLINES_V1


def _conda_elementary_entry():
    fd_raw = os.environ.pop('GPT_TRACE_CONDA_EVENT_FD')
    fd = int(fd_raw)
    if fd < 3:
        raise RuntimeError('untrusted Conda action event descriptor')
    os.set_inheritable(fd, False)
    writer_lock = threading.Lock()

    def emit(event, ident, label):
        payload = (json.dumps({'event': event, 'id': ident, 'label': label[:200],
                               'at': time.monotonic()},
                              separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
        if len(payload) > 4096:
            raise RuntimeError('Conda action event exceeds protocol bound')
        with writer_lock:
            if os.write(fd, payload) != len(payload):
                raise RuntimeError('short Conda action event write')

    root = Path(__file__).resolve().parents[1]
    policy = tomllib.loads((root / 'config/preparation.toml').read_text())['acquisition']
    limit, cadence, cleanup = (_operation_timeout(), _conda_progress_interval(),
                               policy['broker_read_timeout_seconds'])
    if not (type(cleanup) is int and 1 <= cadence <= limit <= 180 and 1 <= cleanup <= limit):
        raise RuntimeError('invalid native Conda compile supervision controls')
    directory = Path(os.environ.pop('GPT_TRACE_CONDA_BYTECODE_DIRECTORY'))
    if not directory.is_absolute():
        raise RuntimeError('native Conda bytecode receipts require an absolute guest path')
    source = root / 'infra/workstation/image/template_conda_trace.py'
    run = __import__('runpy').run_path(str(source))['run_native_conda_actions']
    run(sys.argv[2:], emit, controls=(limit, cadence, cleanup), directory=directory)


def _native_run_conda_elementary(command, runtime, environment):
    import select
    import signal
    import math

    if (len(command) < 6 or command[1:4] != ['-m', 'conda', 'create']
            or '--offline' not in command or '--file' not in command):
        raise RuntimeError('only a pinned offline Conda creation can use the action supervisor')
    limit = _operation_timeout()
    cadence = _conda_progress_interval()
    directory = Path(runtime['guest_local']) / 'bytecode-receipts'
    if not directory.is_absolute():
        raise RuntimeError('native Conda bytecode receipts require an absolute guest path')
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    child_environment = {**environment, 'GPT_TRACE_CONDA_EVENT_FD': str(write_fd),
                         'GPT_TRACE_CONDA_BYTECODE_DIRECTORY': str(directory)}
    wrapper = [command[0], '-I', '-B', str(Path(__file__).resolve()),
               '--conda-elementary-run', *command[3:]]
    with tempfile.TemporaryFile(mode='w+b') as output:
        process = None
        active = {}
        scopes = {}
        paused = {}
        ready = False
        complete = False
        last_event = time.monotonic()
        buffered = bytearray()
        try:
            process = subprocess.Popen(wrapper, cwd=runtime['root'], env=child_environment,
                                       stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.STDOUT, start_new_session=True,
                                       pass_fds=(write_fd,))
            os.close(write_fd)
            write_fd = -1
            while True:
                alive = process.poll() is None
                readable, _, _ = select.select([read_fd], [], [], cadence)
                if not alive and not readable:
                    if buffered:
                        raise RuntimeError('truncated Conda action event stream')
                    raise RuntimeError('Conda action event channel remained open after process exit')
                if readable:
                    data = os.read(read_fd, 65536)
                    if not data:
                        if buffered:
                            raise RuntimeError('truncated Conda action event stream')
                        if process.poll() is None:
                            try:
                                process.wait(timeout=limit)
                            except subprocess.TimeoutExpired as exc:
                                raise TimeoutError(
                                    'Conda action event channel closed while the process '
                                    'remained active after the configured operation deadline') from exc
                        break
                    if data:
                        buffered.extend(data)
                        if len(buffered) > 65536:
                            raise RuntimeError('Conda action event stream exceeded protocol bound')
                        while b'\n' in buffered:
                            line, _, rest = buffered.partition(b'\n')
                            buffered = bytearray(rest)
                            event = json.loads(line)
                            if not isinstance(event, dict) or set(event) != {'event', 'id', 'label', 'at'}:
                                raise RuntimeError('invalid Conda action event')
                            ident, kind, label = event['id'], event['event'], event['label']
                            instant = event['at']
                            if (type(ident) is not int or not isinstance(label, str)
                                    or type(instant) is not float or not math.isfinite(instant)
                                    or instant > time.monotonic() + cadence):
                                raise RuntimeError('invalid Conda action identity/timestamp')
                            if kind == 'ready' and ident == 0 and not ready and not complete:
                                ready = True
                                last_event = instant
                            elif (kind == 'complete' and ident == 0 and ready and not complete
                                  and not active and not paused):
                                complete = True
                                last_event = instant
                            elif not ready or complete:
                                raise RuntimeError('unexpected Conda action transition')
                            elif kind == 'begin' and ident > 0 and ident not in active and ident not in paused:
                                active[ident] = (instant, label)
                                scope = _registered_operation(label, process=process.pid, started=instant,
                                                              supervised=True)
                                scope.__enter__()
                                scopes[ident] = scope
                                last_event = instant
                            elif kind == 'pause' and ident in active:
                                started, original_label = active.pop(ident)
                                if instant - started >= limit:
                                    raise TimeoutError('Conda elementary action exceeded '
                                                       + str(limit) + ' seconds: ' + original_label)
                                scopes.pop(ident).__exit__(None, None, None)
                                paused[ident] = (instant - started, original_label)
                                last_event = instant
                            elif kind == 'resume' and ident in paused:
                                used, original_label = paused.pop(ident)
                                started = instant - used
                                active[ident] = (started, original_label)
                                scope = _registered_operation(original_label, process=process.pid, started=started,
                                                              supervised=True)
                                scope.__enter__()
                                scopes[ident] = scope
                                last_event = instant
                            elif kind == 'end' and ident in active:
                                started, original_label = active.pop(ident)
                                if instant - started >= limit:
                                    raise TimeoutError('Conda elementary action exceeded '
                                                       + str(limit) + ' seconds: ' + original_label)
                                scopes.pop(ident).__exit__(None, None, None)
                                last_event = instant
                            else:
                                raise RuntimeError('unexpected Conda action transition')
                now = time.monotonic()
                if not alive:
                    continue
                for _ident, (started, label) in active.items():
                    if now - started >= limit:
                        raise TimeoutError('Conda elementary action exceeded '
                                           + str(limit) + ' seconds: ' + label)
                if not active and now - last_event >= limit:
                    raise TimeoutError('Conda uninstrumented internal phase exceeded '
                                       + str(limit) + ' seconds without an action event')
            output.seek(0)
            contents = output.read()
            if process.returncode:
                raise RuntimeError('instrumented Conda creation failed (exit '
                                   + str(process.returncode) + '): '
                                   + contents[-10000:].decode(errors='replace'))
            if not ready or not complete or active or paused:
                raise RuntimeError('Conda exited successfully without a complete, balanced action stream')
            return contents
        except BaseException as exc:
            if process is not None:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=cadence)
                    except subprocess.TimeoutExpired:
                        exc.add_note('Conda process did not exit after its process group was killed')
                output.seek(0, os.SEEK_END)
                size = output.tell()
                output.seek(max(0, size - 10000))
                tail = output.read().decode(errors='replace')
                diagnostic = {
                    'exit_code': process.returncode,
                    'ready': ready,
                    'complete': complete,
                    'active_actions': sorted(active.items()),
                    'paused_actions': sorted(paused.items()),
                }
                exc.add_note('Conda supervisor state: ' + json.dumps(diagnostic, ensure_ascii=True)
                             + ('\nConda stdout/stderr tail:\n' + tail if tail else ''))
            raise
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)
            for scope in scopes.values():
                scope.__exit__(None, None, None)



# Pip's locked target interpreter retains its own PEP 517 isolation and hook
# ordering. Only the installer of each build layer is replaced: the host Rust
# resolver supplies exact verified artifacts, and Pip installs one local wheel
# per subprocess. The hook process never performs registry resolution itself.
_NATIVE_PIP_BUILD_LAUNCHER = r"""
import inspect
import json
import socket
import sys
from pip._internal import build_env
from pip._internal.cli.main import main
from pip._internal.utils.subprocess import call_subprocess
from pip._vendor.pyproject_hooks import BuildBackendHookCaller

# A backend may catch a failed subprocess and discard its stderr. Keep those
# diagnostics inside the original hook process and expose them only if that
# hook fails. Do not retry the hook or change its result.
hook_probe = r'''import os
import runpy
import subprocess
import sys

original_popen = subprocess.Popen
captured = bytearray()

class ObservedPopen(original_popen):
    def communicate(self, *args, **kwargs):
        stdout, stderr = super().communicate(*args, **kwargs)
        if self.returncode and stderr:
            data = stderr.encode("utf-8", errors="replace") if isinstance(stderr, str) else stderr
            captured.extend(data[-65536:] + b"\n")
            del captured[:-65536]
        return stdout, stderr

subprocess.Popen = ObservedPopen
sys.argv = sys.argv[1:]
sys.path[0] = os.path.dirname(os.path.abspath(sys.argv[0]))
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except BaseException as exc:
    if captured and (not isinstance(exc, SystemExit) or exc.code not in (None, 0)):
        sys.__stderr__.buffer.write(captured)
        sys.__stderr__.buffer.flush()
    raise
'''
call_hook = BuildBackendHookCaller._call_hook

def observed_hook(self, hook_name, kwargs):
    runner = self._subprocess_runner
    def observe(command, *, cwd=None, extra_environ=None):
        if len(command) != 4:
            raise RuntimeError('locked PEP 517 hook command differs')
        return runner([command[0], '-c', hook_probe, *command[1:]],
                      cwd=cwd, extra_environ=extra_environ)
    with self.subprocess_runner(observe):
        return call_hook(self, hook_name, kwargs)

BuildBackendHookCaller._call_hook = observed_hook

channel = socket.socket(fileno=int(sys.argv[1]))
channel.set_inheritable(False)
with channel, channel.makefile('rwb') as wire:
    def install_verified(requirements, prefix):
        requirements = sorted(set(requirements))
        if not requirements:
            return
        wire.write(json.dumps({'requirements': requirements}).encode() + b'\n')
        wire.flush()
        reply = wire.readline()
        if not reply:
            raise RuntimeError('verified build dependency producer disconnected')
        paths = json.loads(reply)
        if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
            raise RuntimeError('invalid verified build dependency response')
        command = [sys.executable, '-I', '-m', 'pip']
        venv_python = getattr(prefix, 'venv_executable', None)
        if venv_python is not None:
            command.extend(['--python', venv_python])
        for path in paths:
            call_subprocess([*command, 'install',
                             '--ignore-installed', '--no-user', '--prefix', prefix.path,
                             '--no-index', '--no-deps', '--no-compile',
                             '--no-warn-script-location', '--disable-pip-version-check',
                             '--', path], command_desc='install verified build wheel ' + path)

    signature = inspect.signature(build_env.BuildEnvironment.install_requirements)
    if not {'self', 'requirements', 'prefix_as_string', 'kind'} <= set(signature.parameters):
        raise RuntimeError('locked Pip build environment installer API differs')
    if 'finder' in signature.parameters:
        def install(self, *args, **kwargs):
            arguments = signature.bind(self, *args, **kwargs).arguments
            prefix = self._prefixes[arguments['prefix_as_string']]
            if prefix.setup:
                raise RuntimeError('Pip build prefix was already initialized')
            prefix.setup = True
            install_verified(arguments['requirements'], prefix)
        build_env.BuildEnvironment.install_requirements = install
    else:
        def bind_installer(installer):
            api = inspect.signature(installer.install)
            if not {'self', 'requirements', 'prefix', 'kind'} <= set(api.parameters):
                raise RuntimeError('locked Pip build dependency installer API differs')
            def install(self, *args, **kwargs):
                arguments = api.bind(self, *args, **kwargs).arguments
                install_verified(arguments['requirements'], arguments['prefix'])
            installer.install = install
        bind_installer(build_env.SubprocessBuildEnvironmentInstaller)
        if hasattr(build_env, 'InprocessBuildEnvironmentInstaller'):
            bind_installer(build_env.InprocessBuildEnvironmentInstaller)
    sys.argv = ['pip', *sys.argv[2:]]
    raise SystemExit(main())
"""


def _native_build_wheels(pool, target, runtime, requirements):
    """Resolve a PEP 517 build layer with the same verified graph machinery.

    Nested resolutions execute inline rather than occupying another worker of
    the outer solver's metadata executor. Immutable metadata and acquisitions
    are shared. Source-only distributions are built in their own isolated
    environment, with the same exact build dependency producer.
    """
    target = _coerce_target(target)
    if (not isinstance(requirements, list) or
            not all(isinstance(row, str) for row in requirements)):
        raise RuntimeError('invalid PEP 517 build requirements')
    roots = tuple(sorted({str(_parse_registry_requirement(row)) for row in requirements}))
    key = pip_group_key(target, roots)
    shared = _native_solver_cache(pool)
    # Reuse the same candidate/metadata single-flight caches, but do not wait
    # on an executor whose threads may themselves be discovering build layers.
    inline = {name: shared[name] for name in (
        'release_metadata', 'artifact_metadata', 'releases',
        'native_source_probe', 'sources_require_locked_python')}
    with _bounded_lock(pool._state_lock):
        selections = getattr(pool, '_native_build_selections', None)
        if selections is None:
            selections = pool._native_build_selections = _SingleFlightCache()
    records = _memo_get_or_compute(selections, key, lambda: _resolve_registry_plan(
        pool, target, roots, (), key, resolver_cache=inline)) if roots else []
    paths = []
    for record in records:
        sha = record['sha256']
        filename = record['filename']
        if Path(filename).name != filename or not SHA.fullmatch(sha):
            raise RuntimeError('invalid verified build artifact identity')
        folder = runtime['root'] / 'build-wheels' / _target_fingerprint(target) / sha
        folder.mkdir(parents=True, exist_ok=True)
        if record['kind'] == 'wheel':
            path = pool.link_verified_object(sha, folder / filename)
        elif record['kind'] == 'sdist':
            path, _ = _native_source_wheel(pool, target, runtime, record)
        else:
            raise RuntimeError('unknown verified build artifact type')
        paths.append(str(path))
    return paths


def _native_source_build_context(target, record):
    return {'kind': 'pypi-build-sdist', 'name': record['name'],
            'version': record['version'], 'sha256': record['sha256'],
            'target_python': target.python_full_version,
            'target_fingerprint': _target_fingerprint(target)}


def _retain_exploratory_wheel(pool, wheel, sha):
    """Keep the verified build output without selecting it for acquisition."""
    wheel = Path(wheel)
    if wheel.is_symlink() or not wheel.is_file() or not SHA.fullmatch(sha):
        raise RuntimeError('invalid exploratory wheel content')
    target = pool.objects / sha[:2] / sha
    if not pool.available(sha):
        with _registered_operation('retain compiled wheel bytes'):
            target.parent.mkdir(exist_ok=True, parents=True)
            with tempfile.NamedTemporaryFile(prefix='.incoming-', dir=target.parent, delete=False) as output:
                temporary = Path(output.name)
                try:
                    with wheel.open('rb') as source:
                        shutil.copyfileobj(source, output)
                    output.flush()
                    if digest(temporary) != sha:
                        raise RuntimeError('compiled wheel changed before retention')
                    os.fchmod(output.fileno(), 0o444)
                    os.fsync(output.fileno())
                    with _bounded_lock(pool._state_lock):
                        try:
                            os.link(temporary, target, follow_symlinks=False)
                        except FileExistsError:
                            pass  # The competing publication must verify below.
                        _sync_directory(target.parent)
                        _sync_directory(target.parent.parent)
                finally:
                    temporary.unlink(missing_ok=True)
    with _bounded_lock(pool._state_lock):
        if pool.verify_object(sha) != wheel.stat().st_size:
            raise RuntimeError('retained compiled wheel size differs')
        pool._remember_object(sha)
    return target


def _native_source_wheel(pool, target, runtime, record):
    sha, filename = record['sha256'], record['filename']
    if Path(filename).name != filename or not SHA.fullmatch(sha):
        raise RuntimeError('invalid verified build artifact identity')
    with _bounded_lock(pool._state_lock):
        built_wheels = getattr(pool, '_native_built_wheels', None)
        if built_wheels is None:
            built_wheels = pool._native_built_wheels = _SingleFlightCache()
    fingerprint = _target_fingerprint(target)
    def build_wheel():
        folder = runtime['root'] / 'build-wheels' / fingerprint / sha
        folder.mkdir(parents=True, exist_ok=True)
        archive = pool.link_verified_object(sha, folder / filename)
        output = folder / 'wheel'
        output.mkdir()
        python = _native_locked_python(pool, target)
        context = _native_source_build_context(target, record)
        local = _native_metadata_runtime(pool, target, runtime, context)
        observed = _native_metadata_command(
            [python, '-m', 'pip', 'wheel', '--use-pep517', '--no-deps',
             '--wheel-dir', output, archive], local, folder)
        if observed != record['build_requirements']:
            raise RuntimeError('build wheel environment differs from verified source metadata')
        wheels = list(output.glob('*.whl'))
        if len(wheels) != 1 or wheels[0].is_symlink() or not wheels[0].is_file():
            raise RuntimeError('source build did not produce exactly one wheel')
        wheel = wheels[0]
        if _wheel_rank(wheel.name, target) is None:
            raise RuntimeError('built wheel is incompatible with locked target')
        requires, extras = _wheel_core_metadata(wheel, expected_name=record['name'],
            expected_version=record['version'], target=target)
        if (sorted({normalize_legacy_source_requirement(row) for row in requires})
                != sorted(set(record['requirements']))
                or sorted(set(extras)) != sorted(set(record['provides_extra']))):
            raise RuntimeError('built wheel dependencies differ from verified source metadata')
        expected = digest(wheel)
        _retain_exploratory_wheel(pool, wheel, expected)
        return wheel, expected
    path, expected = _memo_get_or_compute(built_wheels, (fingerprint, sha), build_wheel)
    if digest(path) != expected:
        raise RuntimeError('private build wheel changed after construction')
    with _bounded_lock(pool._state_lock):
        built = getattr(pool, '_native_elf_built_wheels', None)
        if built is None:
            built = pool._native_elf_built_wheels = {}
        record = {'path': path, 'sha256': expected, 'filename': path.name}
        if built.setdefault((fingerprint, sha), record) != record:
            raise RuntimeError('conflicting exploratory wheel identity')
    if getattr(pool, 'operation_id', None) is not None:
        inputs = {'source_sha256': sha, 'target': target.as_dict(),
                  'filename': path.name, 'wheel_sha256': expected,
                  'size': path.stat().st_size}
        receipt = pool.stage / 'metadata/compiled-wheels' / (_scoped_checkpoint_key(inputs) + '.json')
        encoded = _planned_json({'inputs': inputs})
        with _bounded_lock(pool._state_lock):
            if receipt.exists():
                if receipt.is_symlink() or receipt.read_bytes() != encoded:
                    raise RuntimeError('compiled wheel evidence differs')
            else:
                write_new(receipt, encoded)
    return path, expected


def _source_header_name(line):
    match = re.fullmatch(r'\s*[^\n]+:\d+(?::\d+)?: fatal error: ([A-Za-z0-9_.+/-]+): No such file or directory', line)
    return match[1] if match else None


def _source_native_rejection(requirements, diagnostics):
    requirements = _native_requirement_paths(requirements)
    if not isinstance(diagnostics, (list, tuple)) or not all(isinstance(line, str) for line in diagnostics):
        raise RuntimeError('invalid source header failure evidence')
    names = {_source_header_name(line) for line in diagnostics}
    if (not requirements or None in names
            or {key.split('@', 1)[0] for key in requirements} != {'header:' + name for name in names}):
        return None
    return {'requirements': requirements, 'diagnostics': sorted(set(diagnostics))}


def _prove_pip_source_compilation(pool, target, record):
    operation = getattr(pool, 'operation_id', None)
    identity = {'operation_id': operation, 'target': target.as_dict(), 'source': record,
                'runtime': _pip_runtime((record,), getattr(pool, 'native_inputs', None), target)}
    identity, checkpoint, previous = _compilation_checkpoint(pool, identity)
    if previous is not None:
        valid = (previous['inputs'] == identity and (
            (set(previous) == {'inputs', 'wheel_sha256'} and SHA.fullmatch(previous['wheel_sha256']))
            or (set(previous) == {'inputs', 'compiler_rejection'}
                and isinstance(previous['compiler_rejection'], str)
                and _source_compilation_error(previous['compiler_rejection']))))
        if not valid:
            raise RuntimeError('verified source compilation identity differs')
        if not (pool.stage / checkpoint).is_file():
            write_new(pool.stage / checkpoint, _planned_json(previous))
        return previous.get('compiler_rejection')
    # An observed compiler failure is not a rejection until the signed lookup
    # has completed. Preserve it even across native exploration rounds.
    unavailable = getattr(pool, 'native_unavailable', {})
    native_path = checkpoint.with_name(checkpoint.stem + '-native.json')
    previous = _compilation_native_checkpoint(pool, identity, native_path)
    if previous is not None:
        failed = previous['native_failure']
        if (previous['inputs'] != identity or set(previous) != {'inputs', 'native_failure'}
                or _source_native_rejection(failed['requirements'], failed['diagnostics']) != failed):
            raise RuntimeError('invalid source native failure evidence')
        if all(unavailable.get(key) == paths for key, paths in failed['requirements'].items()):
            if not (pool.stage / native_path).is_file():
                write_new(pool.stage / native_path, _planned_json(previous))
            return '\n'.join(failed['diagnostics'])
        if (pool.stage / native_path).is_file():
            raise _native_guest_module().NativeGuestRequired(failed['requirements'],
                optional=failed['requirements'], context=_native_source_build_context(target, record),
                header_failures=failed['diagnostics'])
    try:
        _, sha = _native_source_wheel(pool, target, _native_pool_runtime(pool), record)
    except _native_guest_module().NativeGuestRequired as exc:
        # Only the actual failed wheel build of this alternative is eligible.
        # Nested build dependencies and metadata hooks retain their mandatory status.
        failed = (_source_native_rejection(exc.requirements, exc.header_failures)
                  if exc.context == _native_source_build_context(target, record) else None)
        if failed is None:
            raise
        if operation is not None:
            write_new(pool.stage / native_path, _planned_json({'inputs': identity, 'native_failure': failed}))
        if all(unavailable.get(key) == paths for key, paths in failed['requirements'].items()):
            return '\n'.join(failed['diagnostics'])
        exc.optional = frozenset(exc.requirements)
        raise
    except _native_guest_module().NativeSourceCompilationRejected as exc:
        if exc.context != _native_source_build_context(target, record):
            raise
        if not _source_compilation_error(exc.diagnostic):
            raise RuntimeError('invalid source compilation rejection evidence') from exc
        if operation is not None:
            write_new(pool.stage / checkpoint, _planned_json({'inputs': identity, 'compiler_rejection': exc.diagnostic}))
        return exc.diagnostic
    if operation is not None:
        write_new(pool.stage / checkpoint, _planned_json({'inputs': identity, 'wheel_sha256': sha}))
    return None


def _source_compilation_error(line):
    # Admit only source-located language diagnostics. Missing files, tool
    # failures, compiler crashes and other unclassified errors are not
    # negative compilation witnesses.
    match = re.fullmatch(r"\s*[^\n]+:\d+:\d+: error: ([^\n]+)", line.strip())
    if match is None:
        return False
    message = match[1]
    return any(re.fullmatch(pattern, message) for pattern in (
        r".+ has no member named .+",
        r"no member named .+ in .+",
        r"cannot use keyword .+ as .+",
        r"expected .+ before ['‘].+['’](?: token)?",
        r"expected (?:identifier|expression|unqualified-id)",
        r"conflicting types for .+",
        r"incompatible types when .+",
        r"too (?:few|many) arguments to function .+",
        r"['‘].+['’] undeclared \(first use in this function\)",
        r"implicit declaration of function ['‘][A-Za-z_][A-Za-z0-9_]*['’]"
        r"(?:; did you mean ['‘][A-Za-z_][A-Za-z0-9_]*['’]\?)?"
        r"(?: \[-W(?:error=)?implicit-function-declaration\])?",
    ))


# Observe the real target Pip API without changing its resolution, install order,
# build flags or wheel contents. The trace is private to the launcher process.
_NATIVE_PIP_OPERATION_LAUNCHER = r"""
import faulthandler
import functools
import json
import os
import signal
import sys
import time

trace_fd, stack_fd = map(int, sys.argv[1:3])
sys.argv = [sys.argv[0], *sys.argv[3:]]
for fd in (trace_fd, stack_fd):
    os.set_inheritable(fd, False)
stack_stream = os.fdopen(stack_fd, 'wb', buffering=0)
faulthandler.register(signal.SIGUSR1, file=stack_stream, all_threads=True)
if sys.path and sys.path[0] in ('', os.getcwd()):
    sys.path.pop(0)

def emit(event, **fields):
    data = json.dumps(dict(event=event, at=time.monotonic(), **fields),
                      separators=(',', ':')).encode() + b'\n'
    if os.write(trace_fd, data) != len(data):
        raise RuntimeError('incomplete Pip operation trace')
    os.fsync(trace_fd)

emit('ready')
from pip._internal.req.req_install import InstallRequirement

def observe(method):
    original = getattr(InstallRequirement, method)
    @functools.wraps(original)
    def run(self, *args, **kwargs):
        name = self.name
        if not isinstance(name, str) or not name:
            raise RuntimeError('Pip distribution operation lacks its name')
        archive = getattr(self, 'local_file_path', None)
        emit('begin', method=method, name=name,
             archive=os.path.basename(archive) if archive else None)
        try:
            result = original(self, *args, **kwargs)
        except BaseException:
            emit('failed', method=method, name=name)
            raise
        emit('end', method=method, name=name)
        return result
    setattr(InstallRequirement, method, run)

for method in ('install', 'uninstall'):
    observe(method)
"""

_NATIVE_PIP_MAIN = r"""
from pip._internal.cli.main import main
sys.argv = ['pip', *sys.argv[1:]]
raise SystemExit(main())
"""


class _PipMainTrace:
    """Consume actual distribution boundaries, not stdout or timer heartbeats."""
    def __init__(self, path):
        self.path = Path(path)
        self.offset = 0
        self.pending = b''
        self.ready = False
        self.current = None
        self.changed = None

    def drain(self):
        first = None
        with self.path.open('rb') as stream:
            stream.seek(self.offset)
            self.pending += stream.read()
            self.offset = stream.tell()
        while b'\n' in self.pending:
            line, self.pending = self.pending.split(b'\n', 1)
            event = json.loads(line)
            at = event['at']
            if (type(at) not in (int, float) or not 0 <= at <= time.monotonic()
                    or (self.changed is not None and at < self.changed)):
                raise RuntimeError('invalid Pip operation trace clock')
            kind = event['event']
            if kind == 'ready' and not self.ready and self.current is None:
                self.ready = True
            elif kind == 'begin' and self.ready and self.current is None:
                if (event['method'] not in ('install', 'uninstall')
                        or not isinstance(event['name'], str) or not event['name']):
                    raise RuntimeError('invalid Pip distribution operation')
                self.current = event
            elif (kind in ('end', 'failed') and self.current is not None
                    and all(event[key] == self.current[key] for key in ('method', 'name'))):
                self.current = None
            else:
                raise RuntimeError('unbalanced Pip distribution operation trace')
            if first is None:
                first = at
            self.changed = at
        return first

    def label(self):
        if self.current is None:
            return 'Pip main process (outside distribution operation)'
        row = self.current
        return ('Pip ' + row['method'] + ' ' + row['name']
                + (' archive=' + row['archive'] if row['archive'] else ''))[:350]


def _dump_pip_stack(process, trace, path, *, wait=0):
    # Only signal the exact child that has acknowledged handler installation.
    if not trace.ready or process.poll() is not None:
        return
    before = path.stat().st_size
    try:
        process.send_signal(signal.SIGUSR1)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + wait
    while (process.poll() is None and path.stat().st_size == before
           and time.monotonic() < deadline):
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))


def _native_run_pip_elementary(command, runtime, environment, *, metadata_build=False):
    cadence = _conda_progress_interval()
    limit = _operation_timeout()
    stall = _native_pip_stall_timeout()
    with _bounded_lock(_NATIVE_POOL_LOCK):
        meter = runtime.get('_pip_byte_progress')
        if meter is None:
            meter = _NativePipByteProgress(cadence)
            runtime['_pip_byte_progress'] = meter
    if not isinstance(meter, _NativePipByteProgress):
        raise RuntimeError('native Pip progress monitor has invalid ownership')
    identity = hashlib.sha256(
        ('\0'.join(command) + str(threading.get_ident())).encode()).hexdigest()[:12]
    meter.begin(identity)
    tail = bytearray()
    last_output = time.monotonic()
    buffered = bytearray()
    process = None
    leaf_scopes = {}
    channel = child_channel = None
    requests = bytearray()
    resolver = runtime.get('_native_build_resolver')
    observations = set()
    diagnostics = runtime.get('_native_diagnostics')
    source_context = runtime.get('_native_source_context')
    source_build = (metadata_build and command[1:4] == ['-m', 'pip', 'wheel']
                    and isinstance(source_context, dict) and source_context.get('kind') == 'pypi-build-sdist')
    compiler_rejection = None
    trace_directory = tempfile.TemporaryDirectory(prefix='pip-trace-', dir=runtime['root']) if '_diagnostic_directory' not in runtime else None
    trace_root = (Path(trace_directory.name) if trace_directory is not None else
                  Path(tempfile.mkdtemp(prefix='pip-trace-', dir=runtime['_diagnostic_directory'])))
    trace_path, stack_path, output_path = (trace_root / name for name in ('operations.jsonl', 'stacks.log', 'output.log'))
    trace = _PipMainTrace(trace_path)
    root_scope = None
    root_started = None
    root_consumed = 0.0
    root_warned = False
    wheel_observations = set()
    header_failures = set()
    building_wheel = False
    wheel_failed = False
    try:
        environment = {**environment, 'PIP_DEFAULT_TIMEOUT': str(limit)}
        launcher = _NATIVE_PIP_MAIN
        position = next(index for index in range(len(command) - 2)
                        if command[index:index + 2] == ['-m', 'pip'])
        arguments = command[position + 2:]
        fds = []
        if resolver is not None:
            if not metadata_build or command[1:3] != ['-m', 'pip']:
                raise RuntimeError('build dependency producer attached to non-metadata Pip command')
            channel, child_channel = socket.socketpair()
            launcher = _NATIVE_PIP_BUILD_LAUNCHER
            arguments = [str(child_channel.fileno()), *arguments]
            fds.append(child_channel.fileno())
        with trace_path.open('xb', buffering=0) as trace_file, stack_path.open('xb', buffering=0) as stack_file:
            fds.extend((trace_file.fileno(), stack_file.fileno()))
            launch = [*command[:position], '-c', _NATIVE_PIP_OPERATION_LAUNCHER + launcher,
                      str(trace_file.fileno()), str(stack_file.fileno()), *arguments]
            process = subprocess.Popen(launch, cwd=runtime['root'], env=environment,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       start_new_session=True, pass_fds=tuple(fds))
        if child_channel is not None:
            child_channel.close()
            child_channel = None

        descriptor = process.stdout.fileno()
        os.set_blocking(descriptor, False)
        pipe_open = True

        def consume(line):
            nonlocal last_output, compiler_rejection, building_wheel, wheel_failed
            if line.strip():
                last_output = time.monotonic()
            if not meter.observe(identity, line):
                text = line.decode(errors='replace').strip()
                if diagnostics is not None:
                    observed = diagnostics(line.decode(errors='replace'))
                    observations.update(observed)
                    if building_wheel:
                        wheel_observations.update(observed)
                if source_build:
                    if re.fullmatch(r'Building wheel for .+: started', text):
                        building_wheel = True
                        compiler_rejection = None
                        wheel_observations.clear()
                        header_failures.clear()
                    elif building_wheel and _source_header_name(text) is not None:
                        header_failures.add(text)
                    elif building_wheel and _source_compilation_error(text) and compiler_rejection is None:
                        compiler_rejection = text
                    elif building_wheel and (finished := re.fullmatch(
                            r"Building wheel for .+ finished with status '(done|error)'", text)):
                        building_wheel = False
                        wheel_failed = finished[1] == 'error'
                tail.extend(line)
                if len(tail) > 65536:
                    del tail[:-65536]

        leaf_since = {}
        leaf_time = {}
        previous_leaves = set()
        warned_leaves = set()
        observed_parents = set()
        ticks_per_second = os.sysconf('SC_CLK_TCK')
        started = time.monotonic()

        def expired(kind, seconds, message, snapshot, operation=None):
            diagnostic = {
                'timeout': kind, 'limit_seconds': seconds, 'metadata_build': metadata_build,
                'elapsed_seconds': time.monotonic() - started,
                'source': runtime.get('_native_source_context'),
                'processes': [{key: row[key] for key in
                               ('pid', 'ppid', 'state', 'start_ticks', 'cpu_ticks',
                                'reaped_cpu_ticks', 'wait_channel') if key in row}
                              for row in snapshot],
                'command': command, 'pip_operation': operation if operation is not None else trace.current,
            }
            write_new(trace_root / 'timeout.json', _planned_json(diagnostic))
            print('[pool] native pip timeout diagnostic: '
                  + json.dumps(diagnostic, sort_keys=True), file=sys.stderr, flush=True)
            suffix = tail[-5000:].decode(errors='replace')
            raise TimeoutError(message + ('; last output: ' + suffix if suffix else ''))

        while True:
            status = process.poll()
            if status is not None and not pipe_open:
                break
            now = time.monotonic()
            snapshot = _native_process_tree_snapshot(process.pid)
            live = {(row['pid'], row['start_ticks']): row for row in snapshot if row['state'] != 'Z'}
            parents = {row['ppid'] for row in live.values()}
            leaves = {marker for marker in live if marker[0] != process.pid and marker[0] not in parents}
            previous_label = trace.label()
            previous_operation = trace.current
            first_transition = trace.drain()
            if first_transition is not None:
                last_output = max(last_output, trace.changed)
            # Charge root work to the real distribution or orchestration interval.
            # Waiting for a supervised subprocess does not replenish that budget.
            if root_scope is not None:
                boundary = now if first_transition is None else min(now, first_transition)
                if boundary - root_started >= limit:
                    expired('pip-main', limit, previous_label + ' exceeded elementary deadline', snapshot, previous_operation)
                if leaves or status is not None or first_transition is not None:
                    root_consumed = max(0.0, boundary - root_started)
                    root_scope.__exit__(None, None, None)
                    root_scope = None
            if first_transition is not None:
                root_consumed = 0.0
                root_warned = False
            if status is None and not leaves:
                if root_scope is None:
                    root_started = now - root_consumed
                    root_scope = _registered_operation(trace.label(), limit=limit,
                        process=process.pid, started=root_started, supervised=True)
                    root_scope.__enter__()
                if now - root_started >= limit * 0.8 and not root_warned:
                    _dump_pip_stack(process, trace, stack_path)
                    root_warned = True
                if now - root_started >= limit:
                    expired('pip-main', limit, trace.label() + ' exceeded elementary deadline', snapshot)
            observed_parents.update(marker for marker in live if marker[0] in parents)
            observed_parents.intersection_update(live)
            for marker in tuple(leaf_since):
                if marker not in leaves:
                    consumed = now - leaf_since.pop(marker)
                    if marker in live:
                        leaf_time[marker] = consumed
                    leaf_scopes.pop(marker).__exit__(None, None, None)
            for marker in tuple(leaf_time):
                if marker not in live:
                    del leaf_time[marker]
            for marker in sorted(leaves):
                pid, start_ticks = marker
                row = live[marker]
                if marker not in leaf_since:
                    if marker in observed_parents:
                        born = now - leaf_time.get(marker, 0)
                    else:
                        age = time.clock_gettime(time.CLOCK_BOOTTIME) - start_ticks / ticks_per_second
                        born = now - max(0, age)
                    leaf_since[marker] = born
                    description = str(row.get('command') or '')
                    # The parent broker owns the deadline. Supply exact child
                    # identity in its persisted TimeoutError, not a generic name.
                    label = 'Pip subprocess pid=' + str(pid) + ' cmd=' + description[:350]
                    scope = _registered_operation(label, limit=limit,
                                                  process=pid, started=born, supervised=True)
                    scope.__enter__()
                    leaf_scopes[marker] = scope
                else:
                    born = leaf_since[marker]
                if now - born >= limit * 0.8 and marker not in warned_leaves:
                    warned_leaves.add(marker)
                    print('[pool] native pip pending deadline: ' + json.dumps({
                        'pid': pid, 'command': row.get('command'),
                        'source': runtime.get('_native_source_context'),
                        'elapsed_seconds': round(now - born, 2),
                        'wait_channel': row.get('wait_channel'),
                        'cpu_ticks': row.get('cpu_ticks'),
                    }, sort_keys=True), file=sys.stderr, flush=True)
                if now - born >= limit:
                    expired('elementary', limit, 'Pip elementary subprocess exceeded '
                            + str(limit) + ' seconds: '
                            + str(row.get('command', pid))[:800], snapshot)
            for marker, row in live.items():
                if marker[0] != process.pid and row['cpu_ticks'] / ticks_per_second >= limit:
                    expired('elementary', limit, 'Pip elementary subprocess exceeded '
                            + str(limit) + ' CPU seconds: ' + str(row.get('command', marker[0]))[:800], snapshot)
            if leaves != previous_leaves:
                last_output = now
                previous_leaves = leaves
            idle = now - last_output
            # Without an active operation, Pip's own stall deadline catches a
            # backend that is neither producing output nor spawning work.
            if status is None and not leaves and trace.current is None and idle >= stall:
                expired('stall', stall, 'Pip emitted no output and started no elementary '
                        + 'subprocess for ' + str(stall) + ' seconds', snapshot)
            deadlines = [born + limit for born in leaf_since.values()]
            if root_scope is not None:
                deadlines.append(root_started + limit)
                if trace.current is None:
                    deadlines.append(last_output + stall)
            next_check = min(deadlines, default=now + cadence)
            delay = min(cadence, max(0, next_check - time.monotonic())) if status is None else 0
            readers = ([descriptor] if pipe_open else []) + ([channel] if channel is not None else [])
            if readers:
                readable, _, _ = select.select(readers, [], [], delay)
                if pipe_open and descriptor in readable:
                    block = os.read(descriptor, 65536)
                    if block:
                        with output_path.open('ab', buffering=0) as output:
                            output.write(block)
                        buffered.extend(block)
                        while b'\n' in buffered:
                            line, _, rest = buffered.partition(b'\n')
                            buffered = bytearray(rest)
                            consume(line + b'\n')
                        if len(buffered) > 65536:
                            consume(buffered[:65536])
                            del buffered[:65536]
                    else:
                        pipe_open = False
                        if buffered:
                            consume(buffered)
                elif pipe_open and status is not None:
                    raise RuntimeError('Pip exited while a descendant still owns its output')
                if channel is not None and channel in readable:
                    block = channel.recv(65536)
                    if not block:
                        if requests:
                            raise RuntimeError('truncated Pip build dependency request')
                        channel.close()
                        channel = None
                    else:
                        requests.extend(block)
                        if len(requests) > MAX_SOURCE:
                            raise RuntimeError('oversized Pip build dependency request')
                        if b'\n' in requests:
                            line, _, remainder = requests.partition(b'\n')
                            if remainder:
                                raise RuntimeError('concurrent Pip build dependency requests')
                            requests.clear()
                            request = json.loads(line)
                            if not isinstance(request, dict) or set(request) != {'requirements'}:
                                raise RuntimeError('invalid Pip build dependency request')
                            # Pip invokes its installer synchronously. A request
                            # cannot overlap a live backend/install subprocess.
                            if any(row['pid'] != process.pid and row['state'] != 'Z'
                                   for row in _native_process_tree_snapshot(process.pid)):
                                raise RuntimeError('Pip requested build dependencies with live subprocesses')
                            for marker in tuple(leaf_scopes):
                                leaf_scopes.pop(marker).__exit__(None, None, None)
                                leaf_since.pop(marker, None)
                            # The outer Pip process is blocked on the socket.
                            # Only the real producer's individually supervised
                            # resolver, download and package operations run here.
                            if root_scope is not None:
                                root_consumed = time.monotonic() - root_started
                                root_scope.__exit__(None, None, None)
                                root_scope = None
                            paths = resolver(request['requirements'])
                            reply = json.dumps(paths).encode() + b'\n'
                            if len(reply) > MAX_SOURCE:
                                raise RuntimeError('oversized Pip build dependency response')
                            with _registered_operation('Pip build dependency response',
                                                       limit=limit, process=process.pid):
                                channel.settimeout(limit)
                                channel.sendall(reply)
                                channel.settimeout(None)
                            last_output = time.monotonic()
            else:
                try:
                    process.wait(timeout=delay)
                except subprocess.TimeoutExpired:
                    pass
        trace.drain()
        if process.returncode == 0 and (not trace.ready or trace.current is not None or trace.pending):
            raise RuntimeError('successful Pip invocation lacks complete distribution trace')
        if any(row['pid'] != process.pid and row['state'] != 'Z'
               for row in _native_process_tree_snapshot(process.pid)):
            raise RuntimeError('Pip exited while its process group still has live descendants')
        if process.returncode:
            if process.returncode == 1 and wheel_failed:
                observations = wheel_observations
            detail = ('native Pip invocation failed (exit ' + str(process.returncode) + '): '
                      + (json.dumps(source_context, sort_keys=True) + '\n' if source_build else '')
                      + (compiler_rejection + '\n' if compiler_rejection else '')
                      + tail[-5000:].decode(errors='replace'))
            if process.returncode == 1 and wheel_failed and compiler_rejection and not observations:
                raise _native_guest_module().NativeSourceCompilationRejected(compiler_rejection, detail,
                                                                          context=source_context)
            error = RuntimeError(detail)
            if process.returncode == 1 and re.search(
                    r'(?m)^ERROR: (?:No matching distribution found for .+|ResolutionImpossible: .+)$',
                    tail.decode(errors='replace')):
                error.native_pip_returncode = process.returncode
            error.native_observations = observations
            if process.returncode == 1 and wheel_failed:
                error.header_failures = sorted(header_failures)
            raise error
        return bytes(tail)
    except BaseException:
        failure = sys.exc_info()
        if root_scope is not None:
            root_scope.__exit__(*failure)
            root_scope = None
        for marker in tuple(leaf_scopes):
            leaf_scopes.pop(marker).__exit__(*failure)
        if process is not None:
            with _registered_operation('Pip failure evidence and process cleanup'):
                try:
                    _dump_pip_stack(process, trace, stack_path, wait=cadence)
                finally:
                    _stop_native_process_group(process, cleanup_limit=_operation_timeout(), cadence=cadence)
        raise
    finally:
        if root_scope is not None:
            root_scope.__exit__(None, None, None)
        if process is not None:
            process.stdout.close()
        if channel is not None:
            channel.close()
        if child_channel is not None:
            child_channel.close()
        for scope in leaf_scopes.values():
            scope.__exit__(None, None, None)
        meter.end(identity)
        if trace_directory is not None:
            trace_directory.cleanup()


def _native_run(argv, runtime, *, timeout=None, interpreter=None, metadata_build=False, input=None):
    """Run an actual package tool with a complete, per-invocation interpreter PATH.

    Build backends and installed command entrypoints can invoke
    ``#!/usr/bin/env python`` regardless of their own executable name. Bind
    that name to the exact locked Python selected for this operation, without
    modifying global state or contaminating parallel target environments.
    The Miniconda prefix is discoverable even while its bootstrap is underway.
    """
    if 'guest_client' in runtime:
        return runtime['guest_client'].run(argv, runtime, timeout=timeout, interpreter=interpreter,
                                          metadata_build=metadata_build, input=input)
    command = [str(arg) for arg in argv]
    if not command:
        raise RuntimeError('empty native package command')
    environment = dict(runtime['env'])
    base_bin = Path(runtime.get('guest_local', runtime['root'])) / 'conda' / 'bin'
    paths = [str(base_bin)]
    if interpreter is not None:
        selected = Path(interpreter)
        if (not selected.is_absolute() or not selected.is_file()
                or not os.access(selected, os.X_OK)):
            raise RuntimeError('native interpreter is not an executable absolute file: ' + str(selected))
        executable_dir = selected.parent
        if selected.name != 'python':
            # Never add an alias to a host-owned directory. Long /usr/bin/python3.X
            # names use a per-runtime, per-interpreter private launcher instead.
            identity = hashlib.sha256(os.fsencode(str(selected))).hexdigest()
            executable_dir = Path(runtime.get('guest_local', runtime['root'])) / 'python-launchers' / identity
            executable_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            alias = executable_dir / 'python'
            try:
                alias.symlink_to(selected)
            except FileExistsError:
                pass
            if not alias.is_symlink() or os.readlink(alias) != str(selected):
                raise RuntimeError('native interpreter launcher identity mismatch')
        paths.insert(0, str(executable_dir))
    inherited = environment.get('PATH', '')
    if inherited:
        paths.append(inherited)
    environment['PATH'] = os.pathsep.join(paths)
    # The raw pip progress protocol reports CURRENT and TOTAL in real bytes.
    # A global task percentage is intentionally never inferred from group counts.
    for index in range(len(command) - 2):
        if (command[index:index + 2] == ['-m', 'pip']
                and command[index + 2] in {'install', 'wheel', 'uninstall'}):
            if input is not None:
                raise RuntimeError('Pip metadata command cannot accept stdin')
            if command[index + 2] in {'install', 'wheel'}:
                command.insert(index + 3, '--progress-bar=raw')
            return _native_run_pip_elementary(
                command, runtime, environment, metadata_build=metadata_build)
    if (len(command) >= 4 and command[1:4] == ['-m', 'conda', 'create']
            and '--offline' in command):
        return _native_run_conda_elementary(command, runtime, environment)
    if timeout is None:
        timeout = _operation_timeout()
    if type(timeout) is not int or not 1 <= timeout <= _operation_timeout():
        raise RuntimeError('invalid native elementary command timeout')
    if Path(command[0]).name == 'git':
        return _native_git_run_evidence(command, runtime, environment, timeout=timeout, input=input)
    return _native_elementary_subprocess(command, runtime, environment, timeout=timeout, input=input)


_NATIVE_GIT_EVIDENCE_BYTES = 65536


def _native_git_trace_file(path):
    """Keep the beginning and end of a diagnostic stream, including its size."""
    try:
        with Path(path).open('rb') as stream:
            size = os.fstat(stream.fileno()).st_size
            limit = _NATIVE_GIT_EVIDENCE_BYTES
            if size <= limit:
                return {'bytes': size, 'text': stream.read(limit).decode(errors='replace')}
            head = stream.read(limit // 2).decode(errors='replace')
            stream.seek(-limit // 2, os.SEEK_END)
            return {'bytes': size, 'head': head, 'tail': stream.read(limit // 2).decode(errors='replace'),
                    'truncated': True}
    except FileNotFoundError:
        return {'present': False}
    except OSError as exc:
        return {'read_error': str(exc)}


def _native_git_stat(path):
    try:
        info = path.lstat()
        return {'mode': oct(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
                'device': info.st_dev, 'inode': info.st_ino, 'size': info.st_size,
                'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}
    except OSError as exc:
        return {'stat_error': str(exc)}


def _native_git_repository_state(runtime, environment, record, publish):
    """Read the failing guest's object databases without repairing or fetching."""
    context = runtime.get('_native_source_context') or {}
    limit = _operation_timeout()
    deadline = time.monotonic() + limit - _conda_progress_interval()
    env = {**environment, 'GIT_TRACE2_EVENT': '0', 'GIT_TRACE_PACKET': '0',
           'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': ''}
    executable = record['executable']
    if executable is None:
        raise RuntimeError('failed Git command has no resolved executable for read-only probes')
    local = runtime.get('guest_local', runtime['root'])
    record['probes'] = []
    record['repositories'] = {}

    def probe(label, args, *, discard_stdout=False):
        row = {'label': label, 'argv': [executable, *args]}
        record['probes'].append(row)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            row['error'] = 'diagnostic budget exhausted'
            return None
        try:
            with tempfile.TemporaryFile(dir=local) as output:
                result = subprocess.run(row['argv'], cwd=runtime['root'], env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL if discard_stdout else output,
                    stderr=output, timeout=remaining)
                row['exit'] = result.returncode
                output.seek(0)
                row['output'] = output.read(_NATIVE_GIT_EVIDENCE_BYTES).decode(errors='replace')
                row['truncated'] = bool(output.read(1))
        except (OSError, subprocess.TimeoutExpired) as exc:
            row['error'] = str(exc)
        return row.get('output') if row.get('exit') == 0 else None

    with _registered_operation('native Git failure evidence', limit=limit, supervised=True):
        probe('git version', ['version', '--build-options'])
        probe('git exec path', ['--exec-path'])
        for name, commit_field in (('checkout', 'commit'), ('mirror', 'commit'),
                                   ('parent_checkout', 'parent_commit')):
            raw = context.get(name)
            if not isinstance(raw, str) or not Path(raw).is_absolute():
                continue
            path = Path(raw)
            args = ['--git-dir', raw] if name == 'mirror' else ['-C', raw]
            state = {'path': raw, 'directory': _native_git_stat(path)}
            record['repositories'][name] = state
            value = probe(name + ' git directory', [*args, 'rev-parse', '--absolute-git-dir'])
            if value is not None:
                gitdir = Path(value.strip())
                if gitdir.is_absolute():
                    state['gitdir'] = str(gitdir)
                    state['files'] = {item: _native_git_stat(gitdir / item) for item in
                                      ('HEAD', 'shallow', 'packed-refs', 'objects', 'objects/info/alternates', 'objects/pack')}
                    for item in ('HEAD', 'shallow', 'objects/info/alternates'):
                        if (gitdir / item).is_file() and not (gitdir / item).is_symlink():
                            state['files'][item]['content'] = _native_git_trace_file(gitdir / item)
                    try:
                        pack_limit = _NATIVE_GIT_EVIDENCE_BYTES // 512
                        entries = list(itertools.islice((gitdir / 'objects/pack').iterdir(), pack_limit + 1))
                        state['packs'] = {entry.name: _native_git_stat(entry) for entry in entries[:pack_limit]}
                        state['packs_truncated'] = len(entries) > pack_limit
                    except OSError as exc:
                        state['pack_error'] = str(exc)
            sha = context.get(commit_field)
            if isinstance(sha, str) and COMMIT.fullmatch(sha):
                probe(name + ' commit', [*args, 'cat-file', '-t', sha])
                probe(name + ' tree identity', [*args, 'rev-parse', '--verify', sha + '^{tree}'])
                probe(name + ' root tree', [*args, 'cat-file', '-t', sha + '^{tree}'])
                probe(name + ' refs pointing at commit', [*args, 'for-each-ref', '--format=%(objectname) %(refname)', '--points-at', sha])
                probe(name + ' recursive tree read', [*args, 'ls-tree', '-r', '--full-tree', sha], discard_stdout=True)
            publish()


def _native_git_run_evidence(command, runtime, environment, *, timeout, input):
    """Instrument the real command; never change its arguments or retry it."""
    local = runtime.get('guest_local', runtime['root'])
    with tempfile.TemporaryDirectory(prefix='native-git-evidence-', dir=local) as directory:
        trace = Path(directory) / 'trace2.jsonl'
        packets = Path(directory) / 'packets.log'
        env = {**environment, 'GIT_TRACE2_EVENT': str(trace), 'GIT_TRACE_PACKET': str(packets)}
        started = time.monotonic()
        record = {
            'schema': 1, 'argv': command, 'cwd': str(runtime['root']),
            'source': runtime.get('_native_source_context'), 'started_unix_ns': time.time_ns(),
            'uid': os.geteuid(), 'gid': os.getegid(), 'groups': os.getgroups(),
            'executable': shutil.which(command[0], path=environment.get('PATH')),
            'environment': {key: environment[key] for key in (
                'PATH', 'HOME', 'LANG', 'LC_ALL', 'CONDA_PREFIX', 'LD_LIBRARY_PATH',
                'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY',
                'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL',
                'GIT_CONFIG_SYSTEM', 'GIT_ALLOW_PROTOCOL', 'GIT_EXEC_PATH', 'GIT_NO_LAZY_FETCH',
                'GIT_OPTIONAL_LOCKS', 'GIT_TERMINAL_PROMPT', 'GIT_SHALLOW_FILE',
                'GIT_INDEX_FILE', 'GIT_NAMESPACE', 'GIT_CONFIG_COUNT') if key in environment},
        }
        def finish():
            record['elapsed_seconds'] = time.monotonic() - started
            record['trace2'] = _native_git_trace_file(trace)
            record['packet_trace'] = _native_git_trace_file(packets)
        sink = runtime.get('_native_git_failure_sink')
        def publish():
            if sink is not None:
                sink(record)
        try:
            output = _native_elementary_subprocess(command, runtime, env, timeout=timeout, input=input)
        except Exception as error:
            finish()
            record['error'] = str(error)
            record['returncode'] = getattr(error, 'native_returncode', None)
            try:
                record['mountinfo'] = [line for line in Path('/proc/self/mountinfo').read_text().splitlines()
                                       if ' - 9p ' in line or line.split()[4] == '/']
            except OSError as diagnostic:
                record['mountinfo_error'] = str(diagnostic)
            record['command_output_tail'] = getattr(error, 'native_output_tail', None)
            if runtime.get('_native_git_clone_evidence') is not None:
                record['preceding_clone'] = runtime['_native_git_clone_evidence']
            try:
                publish()
                _native_git_repository_state(runtime, environment, record, publish)
            except Exception as diagnostic:
                record['capture_error'] = type(diagnostic).__name__ + ': ' + str(diagnostic)
            try:
                publish()
            except Exception as diagnostic:
                error.add_note('Git evidence publication failed: ' + str(diagnostic))
            if sink is None:
                print('[pool] native Git failure evidence: ' + json.dumps(record, sort_keys=True),
                      file=sys.stderr, flush=True)
            raise
        if command[1:2] == ['clone']:
            finish()
            record['returncode'] = 0
            runtime['_native_git_clone_evidence'] = record
        return output


def _native_elementary_subprocess(command, runtime, environment, *, timeout, input):
    started = time.monotonic()
    with _registered_operation('native package subprocess', limit=timeout, started=started, supervised=True):
        process = subprocess.Popen(command, cwd=runtime['root'], env=environment,
                                   stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            output, _ = process.communicate(input=input, timeout=max(0, started + timeout - time.monotonic()))
            if any(row['state'] != 'Z' for row in _native_process_tree_snapshot(process.pid)):
                raise RuntimeError('native package command exited with live descendants')
        except BaseException:
            _stop_native_process_group(process, cleanup_limit=_operation_timeout(),
                                       cadence=_conda_progress_interval())
            raise
        finally:
            process.stdout.close()
    if process.returncode:
        error = RuntimeError('native package command failed (exit '
            + str(process.returncode) + '): ' + output[-5000:].decode(errors='replace')
            + '; command: ' + shlex.join(command) + '; cwd: ' + str(runtime['root']))
        error.native_returncode = process.returncode
        error.native_output_tail = output[-_NATIVE_GIT_EVIDENCE_BYTES:].decode(errors='replace')
        raise error
    return output


def _native_build_requirements(scratch):
    """Read the distributions installed by pip's real static and dynamic build hooks.

    --no-clean retains pip's isolated build environments. Each metadata command
    gets a private TMPDIR, so concurrent resolutions cannot exchange evidence.
    Each site-packages layer is recorded separately: different backends may need
    different versions of the same build distribution.
    """
    groups = set()
    for environment in sorted(Path(scratch).glob('pip-build-env-*')):
        if environment.is_symlink() or not environment.is_dir():
            raise RuntimeError('unsafe native build environment')
        layers = defaultdict(set)
        for path in environment.rglob('*'):
            if path.is_symlink():
                # Package entrypoints may legitimately be symlinks. Do not
                # inspect their contents or allow symlinks on metadata paths.
                # Directory symlinks could conceal an unrecorded build layer.
                if path.is_dir() or path.name == 'METADATA' or path.name.endswith('.dist-info'):
                    raise RuntimeError('symlink in native build metadata path')
                continue
            if path.name != 'METADATA' or not path.parent.name.endswith('.dist-info'):
                continue
            if not path.is_file() or path.stat().st_size > MAX_SOURCE:
                raise RuntimeError('invalid installed build metadata')
            name, version, _requires, _extras = _core_metadata_fields(path.read_bytes())
            requirement = _parse_registry_requirement(name + '==' + version)
            layers[path.parent.parent].add(str(requirement))
        for requirements in layers.values():
            groups.add(tuple(sorted(requirements)))
    return [list(group) for group in sorted(groups)]


def _native_interpreter_has_stdlib_distutils(runtime, interpreter):
    """Probe the *locked interpreter's* CCompiler export, not the host Python.

    Modern setuptools' vendored distutils.ccompiler no longer exports CCompiler
    through ``from distutils.ccompiler import *``. Historical build backends
    require this name. When the target CPython still provides its own distutils,
    use that implementation for isolated PEP 517 hooks. Newer CPython releases
    without stdlib distutils retain their normal setuptools backend unchanged.
    """
    identity = str(interpreter)
    with _bounded_lock(_NATIVE_POOL_LOCK):
        cache = runtime.setdefault('native_stdlib_distutils', {})
        if identity in cache:
            return cache[identity]
        script = ("import pathlib, sysconfig\n"
                  "source = pathlib.Path(sysconfig.get_path('stdlib')) / 'distutils' / 'ccompiler.py'\n"
                  "if not source.is_file():\n"
                  "    print('absent')\n"
                  "else:\n"
                  "    from distutils.ccompiler import *\n"
                  "    print('usable' if 'CCompiler' in globals() else 'broken')\n")
        probe = {**runtime, 'env': {**runtime['env'], 'SETUPTOOLS_USE_DISTUTILS': 'stdlib'}}
        result = _native_run([interpreter, '-c', script], probe, interpreter=interpreter)
        outcome = result.decode('utf-8').strip().splitlines()[-1:]
        if outcome == ['broken']:
            raise RuntimeError('locked CPython stdlib distutils does not export CCompiler')
        if outcome not in (['usable'], ['absent']):
            raise RuntimeError('cannot verify locked CPython stdlib distutils capability')
        cache[identity] = outcome == ['usable']
        return cache[identity]


def _native_metadata_runtime(pool, target, runtime, source_context):
    return {**runtime, '_native_source_context': source_context,
            '_native_build_resolver': functools.partial(_native_build_wheels, pool, target, runtime)}


def _native_metadata_command(argv, runtime, directory):
    """Execute the production pip command and capture its build-time closure."""
    # Scope the distutils selection to this isolated metadata subprocess only.
    # Do not modify the CAS, project build requirements, pip constraints or
    # other native commands. The build-isolation subprocess inherits the flag.
    if not callable(runtime.get('_native_build_resolver')):
        raise RuntimeError('native metadata requires a verified build dependency producer')
    if 'guest_client' in runtime:
        return runtime['guest_client'].run(argv, runtime, interpreter=argv[0], metadata_build=True,
                                           capture_build_requirements=True)
    use_stdlib = _native_interpreter_has_stdlib_distutils(runtime, argv[0])
    with tempfile.TemporaryDirectory(prefix='build-metadata-', dir=directory) as temporary:
        environment = {**runtime['env'], 'TMPDIR': temporary, 'PYTHONUNBUFFERED': '1'}
        if use_stdlib:
            environment['SETUPTOOLS_USE_DISTUTILS'] = 'stdlib'
        environment['PIP_NO_INDEX'] = '1'
        local = {**runtime, 'env': environment}
        # Pip normally hides backend subprocess output below INFO. The
        # single verbose flag exposes PEP 517 work to our existing reader.
        _native_run([*argv, '--no-index', '--no-cache-dir', '--verbose', '--no-clean'], local,
                    interpreter=argv[0], metadata_build=True)
        return _native_build_requirements(temporary)


def _ensure_metadata_apt(pool, runtime):
    """Materialize the signed OS plan only when an actual probe requires it."""
    closure = getattr(pool, '_metadata_apt_closure', None)
    if closure is None:
        raise RuntimeError('target metadata requires a signed OS discovery plan')
    with runtime['apt_install_lock']:
        if runtime.get('apt_installed'):
            return
        planned = pool._planned_apt
        resolved = {row['sha256']: row for row in closure['resolved']}
        system = {sha: row for sha, row in resolved.items() if 'private_libraries' not in row}
        if (len(resolved) != len(closure['resolved']) or set(planned) != set(system)
                or any(any(row.get(key) != system[sha][key] for key in ('package', 'version', 'architecture'))
                       for sha, row in planned.items())):
            raise RuntimeError('target metadata guest signed APT plan differs from resolved closure')
        aliases = {row['filename']: sha for sha, row in planned.items()}
        if len(aliases) != len(planned):
            raise RuntimeError('duplicate signed system APT archive filename')
        # Only the current signed transaction may supply system archive aliases.
        # A restored CAS object is not evidence that its old filename is active.
        _acquire_planned_apt(pool, planned, planned.keys())
        _pool_progress('Target metadata guest APT installation')
        archives = {path.name: path for path in (pool.stage/'apt/archives').glob('*.deb')}
        if archives.keys() != aliases.keys():
            raise RuntimeError('target metadata guest APT archive aliases differ from signed plan: '
                               + repr(sorted(archives.keys() ^ aliases.keys())))
        records = {}
        for filename, sha in sorted(aliases.items()):
            archive = archives[filename]
            if archive.is_symlink() or not archive.is_file() or not archive.samefile(pool.objects/sha[:2]/sha):
                raise RuntimeError('target metadata guest APT alias differs from signed object: ' + filename)
            records[filename] = {**system[sha], 'size': pool.verify_object(sha)}
        private = set(resolved) - set(system)
        observed_private = set()
        for archive in sorted((pool.stage/'apt/isolated').glob('*.deb')):
            if archive.is_symlink() or not archive.is_file():
                raise RuntimeError('unsafe private APT archive: ' + str(archive))
            sha = digest(archive)
            if sha not in private or sha in observed_private:
                raise RuntimeError('private APT archive outside unique signed closure: ' + archive.name + ' (' + sha + ')')
            if archive.name in records:
                raise RuntimeError('duplicate system/private APT archive filename')
            observed_private.add(sha)
            records[archive.name] = {**resolved[sha], 'size': pool.verify_object(sha)}
        if observed_private != private:
            raise RuntimeError('target metadata guest lacks signed private APT archives: '
                               + repr(sorted(private - observed_private)))
        apt_input = runtime['root'] / 'apt-input'
        apt_input.mkdir()
        for filename, record in sorted(records.items()):
            pool.link_verified_object(record['sha256'], apt_input/filename)
        write_new(apt_input/'acquired.json', json.dumps({'requested':closure['requested'],
            'artifacts':records, 'native_headers':closure.get('native_discovery',{}).get('providers',{})}, sort_keys=True))
        pool.native_guest.run([apt_input], runtime, install_apt=True)
        runtime['apt_installed'] = True


def _native_bootstrap(pool, runtime):
    if runtime['bootstrapped']:
        return Path(runtime.get('guest_local', runtime['root'])) / 'conda' / 'bin' / 'conda'
    path = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    with path.open('rb') as stream:
        bootstrap = tomllib.load(stream)['bootstrap']
    name = bootstrap['miniconda_archive']
    sha = bootstrap['miniconda_sha256']
    if (not re.fullmatch(r'[A-Za-z0-9_.+-]+\.sh', name) or
            not SHA.fullmatch(str(sha))):
        raise RuntimeError('invalid pinned Miniconda bootstrap')
    pool.download('https://repo.anaconda.com/miniconda/' + name,
                  'bootstrap', 'miniconda-installer', sha=sha)
    archive = pool.objects / sha[:2] / sha
    pool.verify_object(sha)
    # The Miniconda installer validates $0 and requires its .sh basename.
    # Preserve the immutable CAS object: link its verified bytes into the
    # private bootstrap scratch instead of copying or renaming the CAS.
    installer = runtime['root'] / name
    if 'guest_client' in runtime:
        pool.link_verified_object(sha, installer)
    else:
        os.link(archive, installer)
    destination = Path(runtime.get('guest_local', runtime['root'])) / 'conda'
    _native_run(['/bin/bash', installer, '-b', '-p', destination], runtime)
    executable = destination / 'bin' / 'conda'
    if 'guest_client' in runtime:
        _native_run(['/usr/bin/test', '-x', executable], runtime)
    elif not executable.is_file():
        raise RuntimeError('pinned Miniconda bootstrap did not install conda')
    runtime['bootstrapped'] = True
    return executable


def _locked_metadata_transaction(pool, target):
    sha = target.python_artifact_sha256
    fields = target.source.split(':', 2)
    if len(fields) != 3 or fields[0] != 'locked-conda':
        raise RuntimeError('native metadata requires an exact locked Conda transaction')
    env_hash, key = fields[1:]
    matches = [row for row in pool.conda_lock['environments'][env_hash]['transactions'] if row['key'] == key]
    if len(matches) != 1 or sha not in matches[0]['packages']:
        raise RuntimeError('metadata target differs from locked Conda transaction')
    packages = matches[0]['packages']
    if pool.conda_lock['artifacts'][sha]['version'] != target.python_full_version:
        raise RuntimeError('locked native Python differs from target identity')
    return key, packages, _conda_transaction_identity(packages)


def _scoped_metadata_apt_identity(closure, scope):
    providers = closure.get('native_discovery', {}).get('providers', {})
    active = {key: row for key, row in providers.items()
              if (row.get('placement') != 'isolated' or scope is None or '#' not in key
                  or key.rsplit('#', 1)[1] == scope)}
    resolved = []
    for row in closure['resolved']:
        if 'private_libraries' in row:
            libraries = {key: record for key, record in row['private_libraries'].items() if key in active}
            if not libraries:
                continue
            row = {**row, 'private_libraries': libraries}
        resolved.append(row)
    data = {'golden': closure['golden_dpkg_status_sha256'], 'providers': active,
            'resolved': sorted(resolved, key=lambda row: (
                row['package'], row['architecture'], row['version'], row['sha256']))}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _metadata_apt_inputs(pool, closure, targets):
    import runpy
    os_packages = Path(__file__).resolve().parents[1] / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/os_packages.py'
    native_scope = runpy.run_path(str(os_packages))['native_scope']
    old_shape = {'golden': closure['golden_dpkg_status_sha256'],
                 'resolved': sorted(closure['resolved'], key=lambda row: (
                     row['package'], row['architecture'], row['version'], row['sha256']))}
    legacy = hashlib.sha256(json.dumps(old_shape, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    result = {}
    for target in targets:
        target = _coerce_target(target)
        scope = None
        if target.python_artifact_sha256 is not None:
            _, _, identity = _locked_metadata_transaction(pool, target)
            interpreter = _metadata_prefix(pool.native_guest.local, identity) / 'bin' / 'python'
            scope = native_scope('metadata', str(interpreter))
        native = _scoped_metadata_apt_identity(closure, scope)
        if target.python_artifact_sha256 is not None:
            native = hashlib.sha256(json.dumps([native, identity], separators=(',', ':')).encode()).hexdigest()
        result[_target_fingerprint(target)] = native
    return {'legacy': legacy, 'targets': result}


def _metadata_prefix(local, identity):
    return Path(local) / 'envs' / identity


def _conda_archive_path(root, record):
    return _conda_abi_module().archive_path(root, record)


@functools.lru_cache(maxsize=1)
def _conda_abi_module():
    spec = importlib.util.spec_from_file_location('pool_conda_abi', Path(__file__).with_name('conda_abi_lock.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _conda_transaction_identity(packages):
    return hashlib.sha256(json.dumps(packages, separators=(',', ':')).encode()).hexdigest()


def _create_metadata_prefix(runtime, conda, packages, artifacts, version):
    identity = _conda_transaction_identity(packages)
    prefix = _metadata_prefix(runtime['guest_local'], identity)
    explicit = [_conda_archive_path(runtime['root'] / 'archives', artifacts[sha]).as_uri() for sha in packages]
    explicit_file = runtime['root'] / ('python-' + identity + '.explicit')
    data = '@EXPLICIT\n' + '\n'.join(explicit) + '\n'
    if explicit_file.exists():
        if explicit_file.is_symlink() or explicit_file.read_text() != data:
            raise RuntimeError('metadata Conda explicit input changed')
    else:
        write_new(explicit_file, data)
    _native_run([conda.parent / 'python', '-m', 'conda', 'create', '--offline', '--yes',
                 '--prefix', prefix, '--file', explicit_file], runtime, interpreter=conda.parent / 'python')
    python = prefix / 'bin' / 'python'
    actual = _native_run([python, '-c', 'import platform; print(platform.python_version())'],
                         runtime, interpreter=python).decode().strip()
    if actual != version:
        raise RuntimeError('materialized locked interpreter has the wrong patch version')
    _native_run([python, '-m', 'pip', '--version'], runtime, interpreter=python)
    return python


def _conda_abi_context(pool, lock_sha, closure):
    # Bind checkpoints to the exact historical input, verifier and target OS.
    # Per-environment private library additions do not invalidate unrelated scopes.
    source = Path(__file__).resolve().parents[1]
    adapter = source / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    native_scope = __import__('runpy').run_path(str(adapter / 'os_packages.py'))['native_scope']
    policy = tomllib.loads((source / 'config/preparation.toml').read_text())
    common = {'source_lock_sha256': lock_sha, 'golden': _golden_dependency(),
              'bootstrap': policy['bootstrap'], 'budget': policy['acquisition']['conda_abi_max_attempts'],
              'sources': {name: digest(source / name) for name in (
                  'scripts/conda_abi_lock.py', 'scripts/superbench_pool.py', 'scripts/native_guest_execution.py',
                  'infra/workstation/image/template_conda_trace.py',
                  str((adapter / 'guest_runtime.py').relative_to(source)),
                  str((adapter / 'os_packages.py').relative_to(source)))}}
    contexts = {tx['key']: hashlib.sha256(json.dumps(
        [common, env, tx, _scoped_metadata_apt_identity(closure, native_scope('environment', env))],
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        for env, row in pool.conda_lock['environments'].items() for tx in row['transactions']}
    return common, contexts


def _checkpoint_identity_module():
    path = Path(__file__).with_name('checkpoint_identity.py')
    spec = importlib.util.spec_from_file_location('pool_checkpoint_identity', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scoped_checkpoint_identity(pool, kind):
    module = _checkpoint_identity_module()
    root = Path(__file__).resolve().parents[1]
    with _registered_operation('checkpoint computation identity ' + kind):
        identity, historical = module.component_identity(root, kind, pool.checkpoint_sources)
    golden = _golden_dependency()
    return {**identity, 'golden': golden}, [(origin, sources) for origin, sources, target in historical if target == golden]


def _checkpoint_from_origin(origin, relative):
    path = origin / relative
    if path.is_symlink() or not path.resolve().is_relative_to(origin.resolve()):
        raise RuntimeError('unsafe retained computation checkpoint')
    if not path.exists():
        return None
    if not path.is_file():
        raise RuntimeError('retained computation checkpoint is not a regular file')
    return json.loads(path.read_bytes())


def _agree_checkpoint(previous, candidate):
    if previous is not None and previous != candidate:
        raise RuntimeError('conflicting completed results for one computation identity')
    return candidate


def _conda_abi_context_keys(pool, closure, common):
    source = Path(__file__).resolve().parents[1]
    adapter = source / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    native_scope = __import__('runpy').run_path(str(adapter / 'os_packages.py'))['native_scope']
    return {tx['key']: hashlib.sha256(json.dumps(
        [common, env, tx, _scoped_metadata_apt_identity(closure, native_scope('environment', env))],
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        for env, row in pool.conda_lock['environments'].items() for tx in row['transactions']}


def _conda_abi_checkpoint_context(pool, lock_sha, closure):
    legacy_common, _ = _conda_abi_context(pool, lock_sha, closure)
    scoped, historical = _scoped_checkpoint_identity(pool, 'conda-abi')
    common = {**legacy_common, 'sources': scoped}
    identities = _conda_abi_context_keys(pool, closure, common)
    if historical:
        abi = _conda_abi_module()
        transactions = {tx['key']: tx for env in pool.conda_lock['environments'].values()
                        for tx in env['transactions']}
        migrated = {}
        for origin, sources in historical:
            if not legacy_common['sources'].keys() <= sources.keys():
                continue
            old_common = {**legacy_common, 'sources': {name: sources[name] for name in legacy_common['sources']}}
            old_keys = _conda_abi_context_keys(pool, closure, old_common)
            for key, old_identity in old_keys.items():
                relative = Path('metadata/conda-abi-checkpoints') / (old_identity + '.json')
                value = _checkpoint_from_origin(origin, relative)
                if value is None:
                    continue
                if set(value) != {'identity', 'receipt'} or value['identity'] != old_identity:
                    raise RuntimeError('historical Conda ABI checkpoint identity differs')
                receipt = abi.validate_receipt(pool.conda_lock, transactions[key], value['receipt'])
                migrated[key] = _agree_checkpoint(migrated.get(key), receipt)
        if migrated:
            # Migration publishes new records; it never renames or alters an old receipt.
            destination = pool.pip_cache / 'checkpoint-migration'
            for key, receipt in sorted(migrated.items()):
                relative = Path('metadata/conda-abi-checkpoints') / (identities[key] + '.json')
                write_new(destination / relative, json.dumps({'identity': identities[key], 'receipt': receipt}, sort_keys=True))
            pool.checkpoint_sources = (*pool.checkpoint_sources, destination)
            print('[pool] migrated verified Conda ABI checkpoint identities: ' + str(len(migrated)), flush=True)
    return common, identities


def _explore_conda_abi(pool, lock_sha, closure, environments, runtime):
    abi = _conda_abi_module()
    original = pool.conda_lock
    artifacts = abi.historical_artifacts(original)
    for sha, record in artifacts.items():
        if (record.get('sha256') != sha or not SHA.fullmatch(sha)
                or _validate_conda_lock_url(record['url'], record['name'], record['version'], record['build']) != record['url']):
            raise RuntimeError('invalid historical Conda archive identity')
    context, identities = _conda_abi_checkpoint_context(pool, lock_sha, closure)
    budget = context['budget']
    if type(budget) is not int or budget < 1:
        raise RuntimeError('invalid Conda ABI search budget')
    checkpoint_root = pool.stage / 'metadata/conda-abi-checkpoints'
    checkpoint_root.mkdir()
    completed = {}
    for key, identity in sorted(identities.items()):
        relative = Path('metadata/conda-abi-checkpoints') / (identity + '.json')
        if getattr(pool, 'sealed_links', None) is not None:
            with _registered_operation('verified shared ABI result lookup'):
                response = pool._cas_request({'lookup_abi_result': identity})
            if response == {'available': True}:
                value = json.loads((pool.stage / relative).read_bytes())
                if value['identity'] != identity:
                    raise RuntimeError('shared ABI result identity changed')
                completed[key] = value['receipt']
                continue
            if response != {'available': False}:
                raise RuntimeError('shared ABI result lookup refused: ' + repr(response))
        for origin in pool.checkpoint_sources:
            path = origin / relative
            if path.is_symlink() or not path.resolve().is_relative_to(origin.resolve()):
                raise RuntimeError('unsafe retained Conda ABI checkpoint')
            if path.is_file():
                value = json.loads(path.read_bytes())
                if value['identity'] != identity:
                    raise RuntimeError('Conda ABI checkpoint identity changed')
                completed[key] = value['receipt']
                write_new(pool.stage / relative, path.read_bytes())
                break
    # A sealed complete result with identical validator, target and transaction
    # evidence does not require the metadata OS or Miniconda to be installed again.
    if set(completed) == set(identities):
        for origin in pool.checkpoint_sources:
            path = origin / abi.ABI_RESULT
            if path.is_symlink() or not path.resolve().is_relative_to(origin.resolve()):
                raise RuntimeError('unsafe complete Conda ABI result')
            if not path.is_file():
                continue
            receipt = json.loads(path.read_bytes())
            if (receipt.get('source_lock_sha256') != lock_sha
                    or receipt.get('apt_closure_sha256') != digest(pool.stage/'metadata/apt-closure.json')
                    or receipt['result']['transactions'] != completed):
                continue
            target = receipt['result']['target']
            source = Path(__file__).resolve().parents[1]
            adapter = source/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
            if any(target.get(key) != digest(file) for key, file in (
                ('validator_sha256', source/'scripts/conda_abi_lock.py'),
                ('runtime_sha256', adapter/'guest_runtime.py'),
                ('os_packages_sha256', adapter/'os_packages.py'))):
                continue
            effective = abi.effective_lock(original, receipt['result'])
            write_new(pool.stage / abi.ABI_RESULT, _planned_json(receipt))
            write_new(pool.stage / abi.EFFECTIVE_LOCK, _planned_json(effective))
            return effective
    _ensure_metadata_apt(pool, runtime)
    _native_bootstrap(pool, runtime)
    archive_root = runtime['root'] / 'archives'
    archive_root.mkdir(exist_ok=True)
    provided = set()

    def provide_archives(request):
        if (not isinstance(request, list) or not request or len(request) != len(set(request))
                or not all(isinstance(sha, str) and sha in artifacts for sha in request)):
            raise RuntimeError('invalid Conda metadata archive demand')
        missing = set(request) - provided
        if missing:
            references = {sha: ['target-abi-probe'] for sha in missing}
            entries = {sha: (artifacts[sha]['url'], pool.stage / 'downloads' / ('conda-' + sha))
                       for sha in missing}
            volume = _sha_archive_plan(pool, entries, 'Conda probe archives')
            _acquire_conda_archives(pool, artifacts, references, category='conda-exploration', volume=volume)
            for sha in sorted(missing):
                path = _conda_archive_path(archive_root, artifacts[sha])
                path.parent.mkdir(parents=True, exist_ok=True)
                pool.link_verified_object(sha, path)
            provided.update(missing)
        return sorted(request)

    recipes = {key: row['original_script'] for key, row in environments.items()}
    request = {'lock': original, 'recipes': recipes,
               'post_specs': {key: conda_post_install_specs(script) for key, script in recipes.items()},
               'context': context, 'identities': identities, 'completed': completed,
               'checkpoint_root': str(checkpoint_root)}
    request_path = runtime['root'] / 'conda-abi-request.json'
    write_new(request_path, json.dumps(request, sort_keys=True))
    _pool_progress('Target Conda ABI exploration', 0, len(identities), 'transactions')
    response = json.loads(pool.native_guest.run([request_path],
        {**runtime, '_conda_archive_resolver': provide_archives}, conda_abi=True))
    result = response['result']
    effective = abi.effective_lock(original, result)
    # Only the selected, validated transactions supply the exact Python targets
    # for subsequent static and dynamic Pip analysis.
    selected = {_conda_transaction_identity(tx['packages']) for env in effective['environments'].values() for tx in env['transactions']}
    if not set(response['materialized']) <= selected:
        raise RuntimeError('Conda ABI guest reported an unselected materialization')
    runtime['prefixes'].update({identity: _metadata_prefix(runtime['guest_local'], identity) / 'bin/python'
                                for identity in response['materialized']})
    receipt = {'schema': 1, 'source_lock_sha256': lock_sha,
               'apt_closure_sha256': digest(pool.stage / 'metadata/apt-closure.json'), 'result': result}
    write_new(pool.stage / abi.ABI_RESULT, json.dumps(receipt, sort_keys=True, separators=(',', ':')))
    write_new(pool.stage / abi.EFFECTIVE_LOCK, json.dumps(effective, sort_keys=True, separators=(',', ':')))
    _pool_progress('Target Conda ABI exploration', len(identities), len(identities), 'transactions')
    return effective


def _native_locked_python(pool, target):
    """Materialize the exact transaction inside the offline target VM."""
    target = _coerce_target(target)
    sha = target.python_artifact_sha256
    if sha is None:
        if target != _golden_target() or target.interpreter_sha256 is None:
            raise RuntimeError('metadata requires a verified system target interpreter')
    else:
        key, packages, identity = _locked_metadata_transaction(pool, target)
    # Reject a mismatched target before starting the VM or acquiring OS archives.
    runtime = _native_pool_runtime(pool)
    _ensure_metadata_apt(pool, runtime)
    if sha is None:
        with _bounded_lock(_NATIVE_POOL_LOCK):
            cached = runtime.get('system_python')
            if cached is not None:
                return cached
        # The executable is selected in the actual guest, then independently
        # compared against the sealed Golden identity.
        script = ("import hashlib, json, platform, sys; from pathlib import Path; "
                  "p = Path(sys.executable).resolve(strict=True); "
                  "print(json.dumps({'path': str(p), 'version': platform.python_version(), "
                  "'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}))")
        actual = json.loads(_native_run(['/usr/bin/python3', '-I', '-c', script], runtime))
        if actual['version'] != target.python_full_version or actual['sha256'] != target.interpreter_sha256:
            raise RuntimeError('system metadata interpreter differs from verified Golden identity')
        python = Path(actual['path'])
        with _bounded_lock(_NATIVE_POOL_LOCK):
            runtime['system_python'] = python
        return python
    with _bounded_lock(_NATIVE_POOL_LOCK):
        cached = runtime['prefixes'].get(identity)
        if cached is not None:
            return cached
        pending_by_sha = runtime.setdefault('locked_python_inflight', {})
        pending = pending_by_sha.get(identity)
        owner = pending is None
        if owner:
            pending = _OwnedFuture()
            pending_by_sha[identity] = pending
    if not owner:
        return _shared_future_result(pending)
    try:
        archive_root = runtime['root'] / 'archives'
        archive_root.mkdir(exist_ok=True)
        for package_sha in packages:
            item = pool.conda_lock['artifacts'][package_sha]
            pool.download(item['url'], 'conda', key, sha=package_sha)
            archive = _conda_archive_path(archive_root, item)
            archive.parent.mkdir(parents=True, exist_ok=True)
            pool.link_verified_object(package_sha, archive)
        with runtime['conda_install_lock']:
            conda = _native_bootstrap(pool, runtime)
            python = _create_metadata_prefix(runtime, conda, packages, pool.conda_lock['artifacts'],
                                             target.python_full_version)
    except BaseException as error:
        pending.set_exception(error)
        raise
    else:
        with _bounded_lock(_NATIVE_POOL_LOCK):
            runtime['prefixes'][identity] = python
            pending_by_sha.pop(identity, None)
        pending.set_result(python)
        return python


def _native_acquired_archive(pool,runtime,url,sha,category,key):
    """Import pip's HTTP-cache bytes into CAS instead of fetching them twice."""
    already=pool.objects/sha[:2]/sha
    if pool.available(sha):
        with _bounded_lock(pool._state_lock):pool.by_url[url]=sha
        return pool.reference(sha,category,key,already.stat().st_size)
    with _bounded_lock(_NATIVE_POOL_LOCK):
        index=runtime.setdefault('http_content_index',{})
        cache_root=Path(runtime['env']['PIP_CACHE_DIR'])
        if cache_root.is_symlink() or not cache_root.is_dir():
            raise RuntimeError('unsafe native pip HTTP cache')
        for body in cache_root.rglob('*.body'):
            if body.is_symlink() or not body.is_file():
                raise RuntimeError('unsafe pip HTTP cache body')
            if body in runtime.setdefault('http_content_scanned',set()):
                continue
            index[digest(body)]=body
            runtime['http_content_scanned'].add(body)
        cached=index.get(sha)
        if cached is not None and cached.is_file() and digest(cached)==sha:
            # Never hardlink a mutable pip HTTP cache file into permanent CAS.
            target=pool.stage/'downloads'/('pip-cached-'+sha)
            if not target.exists():
                shutil.copyfile(cached,target)
            if digest(target)!=sha:
                raise RuntimeError('pip HTTP cache contents changed during archival')
            result=pool.put(target,category,key,verified_sha=sha,durable=True)
            with _bounded_lock(pool._state_lock):pool.by_url[url]=sha
            return result
    # The backend may explicitly mark an archive as non-cacheable. Downloading
    # its pinned bytes is then necessary; no unverified local data is accepted.
    return pool.download(url,category,key,sha=sha)



def _merge_deferred_build_groups(pool, groups):
    """Add verified native build roots to the single global Pip closure plan."""
    for key,group in sorted(getattr(pool,'_deferred_build_groups',{}).items()):
        previous=groups.get(key)
        if previous is None:
            groups[key]=group
        else:
            if (previous['target']!=group['target']
                    or previous['requirements']!=group['requirements']
                    or previous['constraints']!=group['constraints']
                    or previous['preferred_versions']!=group['preferred_versions']
                    or previous['no_deps'] is not group['no_deps']):
                raise RuntimeError('inconsistent deferred PEP 517 closure identity: '+key)
            previous['required']=True
            previous['steps'].extend(group['steps'])


def _native_acquire_build_dependencies(pool,target,packages,*,defer=False,build_roots=None):
    """Acquire PEP 517 build closures, or register them for the global planner."""
    plans = {}
    groups = set()
    for row in packages:
        if row['kind']!='sdist':continue
        observed = row.get('build_requirements')
        if not isinstance(observed, list):
            raise RuntimeError('native source plan lacks observed build dependencies')
        for requirements in observed:
            if not isinstance(requirements, list) or not all(isinstance(item, str) for item in requirements):
                raise RuntimeError('invalid observed build dependency group')
            if requirements:
                groups.add(tuple(sorted(set(requirements))))
    for requires in sorted(groups):
        key=pip_group_key(target,requires)
        if build_roots is not None:
            build_roots.add(key)
        group={'target':target.as_dict(),'requirements':sorted(set(requires)),
               'constraints':[],'preferred_versions':{},'no_deps':False,'required':True,
               'tasks':[],'steps':['observed PEP517 build environment']}
        if defer:
            # Native metadata discovery must not materialize Pip closures before
            # all task roots are known and the global plan is constructed.
            with _bounded_lock(pool._state_lock):
                pending=getattr(pool,'_deferred_build_groups',None)
                if pending is None:
                    pending={}
                    pool._deferred_build_groups=pending
                previous=pending.setdefault(key,group)
                if (previous['target']!=group['target']
                        or previous['requirements']!=group['requirements']):
                    raise RuntimeError('conflicting native PEP 517 build group')
            continue
        acquire_pip_group(pool,key,group)
        plans[key] = digest(pool.stage/'metadata'/('pip-plan-'+key+'.json'))
    return plans



class _IncompatibleSourceCandidate(RuntimeError):
    """Definitive incompatibility of a verified source candidate."""


class _IncompatibleSourceSyntax(_IncompatibleSourceCandidate):
    """Verified sdist setup.py cannot parse on the locked target CPython."""


class _IncompatibleSourceIdentity(_IncompatibleSourceCandidate):
    """Verified sdist's target metadata names a different distribution or release."""


class _IncompatibleSourceCompilation(_IncompatibleSourceCandidate):
    """A targeted build of this exact source/target pair failed conclusively."""


def _source_python_classifier_gap(classifiers, requires_python, target):
    """Classifiers are a probe trigger, never a compatibility constraint."""
    if (not isinstance(classifiers, list)
            or not all(isinstance(value, str) for value in classifiers)):
        raise RuntimeError('invalid source Python classifiers')
    if requires_python is not None and not isinstance(requires_python, str):
        raise RuntimeError('invalid source Requires-Python metadata')
    if requires_python:
        return False
    major, minor = map(int, target.python_version.split('.'))
    declared = set()
    for value in classifiers:
        match = re.fullmatch(r'Programming Language :: Python :: (\d+)\.(\d+)', value)
        if match is not None and int(match[1]) == major:
            declared.add(int(match[2]))
    return bool(declared) and minor < min(declared)


def _source_core_python_gap(raw, target):
    if raw is None:
        return False
    from email.parser import Parser
    metadata = Parser().parsestr(raw.decode('utf-8'), headersonly=True)
    if metadata.defects:
        raise RuntimeError('malformed source core metadata')
    return _source_python_classifier_gap(metadata.get_all('Classifier', []),
                                         metadata.get('Requires-Python'), target)


def _require_source_compilation(pool, target, record):
    diagnostic = _prove_pip_source_compilation(pool, target, record)
    if diagnostic is not None:
        raise _IncompatibleSourceCompilation(
            f"verified source {record['filename']} (sha256={record['sha256']}, "
            f"Python {target.python_full_version}) rejected by target compiler: {diagnostic}")


@_supervised_operation
def _legacy_setup_entries(archive):
    archive = Path(archive)
    entries = {}
    # The static metadata path reads a SHA-named CAS object, not its original filename.
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            for item in source.infolist():
                name = item.filename
                parts = name.split('/')
                if (len(parts) in (1, 2) and name and not item.is_dir()
                        and parts[-1] in {'setup.py', 'pyproject.toml'}
                        and all(part not in ('', '.', '..') for part in parts)):
                    if name in entries:
                        raise RuntimeError('duplicate verified source root metadata member')
                    if item.file_size > MAX_SOURCE:
                        raise RuntimeError('verified source setup metadata exceeds size limit')
                    with source.open(item) as stream:
                        raw = stream.read(MAX_SOURCE + 1)
                    if len(raw) > MAX_SOURCE:
                        raise RuntimeError('verified source setup metadata exceeds size limit')
                    entries[name] = raw
    else:
        with tarfile.open(archive, mode='r:*') as source:
            for item in source:
                name = item.name.removeprefix('./')
                parts = name.split('/')
                if (len(parts) in (1, 2) and item.isfile()
                        and parts[-1] in {'setup.py', 'pyproject.toml'}
                        and all(part not in ('', '.', '..') for part in parts)):
                    if name in entries:
                        raise RuntimeError('duplicate verified source root metadata member')
                    if item.size > MAX_SOURCE:
                        raise RuntimeError('verified source setup metadata exceeds size limit')
                    stream = source.extractfile(item)
                    if stream is None:
                        raise RuntimeError('verified source root metadata unreadable')
                    with stream:
                        raw = stream.read(MAX_SOURCE + 1)
                    if len(raw) > MAX_SOURCE:
                        raise RuntimeError('verified source setup metadata exceeds size limit')
                    entries[name] = raw
    return entries


def _check_legacy_setup_syntax(archive, interpreter, runtime):
    """Compile, never execute, setuptools' setup.py with the LOCKED target Python.

    Read only the archive members at its distribution root; no extraction or
    import of untrusted package code. Do not preflight non-setuptools backends.
    """
    entries = _legacy_setup_entries(archive)
    setup_names = [name for name in entries if name.split('/')[-1] == 'setup.py']
    if not setup_names:
        return
    if len(setup_names) != 1:
        raise RuntimeError('ambiguous verified source root setup.py')
    setup_name = setup_names[0]
    parent = setup_name.rpartition('/')[0]
    project_name = parent + '/pyproject.toml' if parent else 'pyproject.toml'
    if project_name in entries:
        import tomllib
        spec = tomllib.loads(entries[project_name].decode('utf-8'))
        build_system = spec.get('build-system', {})
        backend = build_system.get('build-backend', 'setuptools.build_meta:__legacy__')
        if not isinstance(backend, str):
            raise RuntimeError('invalid source PEP 517 build backend')
        if backend.split(':', 1)[0] != 'setuptools.build_meta':
            return
    # Exact target grammar and source encoding, not the controller's Python.
    # The native transport merges stderr into stdout. Compile warnings are not
    # syntax errors and must not enter the machine-readable result. Disable site
    # startup as well: this probe needs only the interpreter's grammar and codecs.
    script = ("import sys, warnings\n"
              "try:\n"
              "    with warnings.catch_warnings():\n"
              "        warnings.simplefilter('ignore')\n"
              "        compile(sys.stdin.buffer.read(), 'setup.py', 'exec')\n"
              "except SyntaxError as exc:\n"
              "    print('invalid:' + str(exc.lineno) if exc.lineno and exc.lineno > 0 else 'invalid')\n"
              "else:\n"
              "    print('valid')\n")
    output = _native_run([str(interpreter), '-I', '-B', '-S', '-c', script], runtime, interpreter=interpreter,
                         input=entries[setup_name])
    outcome = output.strip()
    if outcome == b'invalid' or re.fullmatch(rb'invalid:[1-9][0-9]*', outcome):
        location = (' at line ' + outcome.split(b':', 1)[1].decode('ascii')) if b':' in outcome else ''
        raise _IncompatibleSourceSyntax('verified source setup.py cannot compile on '
                                        + str(interpreter) + location)
    if outcome != b'valid':
        raise RuntimeError('invalid locked Python setup.py syntax-probe response: ' + repr(output[-5000:]))


def _native_source_candidate_metadata(pool, candidate, key, target):
    """Read the *real target* PEP 517 metadata for one SHA-verified sdist.

    This path is used for every sdist under the verified graph solver. Wheels
    instead use PyPI's hash-verified core-metadata sidecars or their own METADATA.
    Neither the metadata hook nor the installer gets an unbounded mixed graph.
    """
    target = _coerce_target(target)
    if candidate['kind'] != 'sdist':
        raise RuntimeError('native source hook requires a source distribution')
    sha, url = _candidate_artifact_identity(candidate)
    filename = candidate['filename']
    parsed = urllib.parse.urlsplit(url)
    if (not isinstance(filename, str) or Path(filename).name != filename
            or filename in {'.', '..'}
            or not filename.endswith(('.tar.gz', '.tar.bz2', '.zip'))
            or parsed.scheme != 'https' or parsed.hostname != 'files.pythonhosted.org'
            or urllib.parse.unquote(parsed.path.rsplit('/', 1)[-1]) != filename
            or parsed.username or parsed.password or parsed.fragment):
        raise RuntimeError('untrusted native source archive identity')
    # The CAS is authoritative: pip never gets a downloaded archive without
    # verifying its expected digest and exact PyPI distribution provenance.
    actual = pool.download(url, 'python-source', key, sha=sha)
    if actual != sha:
        raise RuntimeError('native source artifact identity differs')
    # Use artifact-specific metadata, not the current release's project-wide
    # classifiers. A declared lower supported minor is only a reason to probe.
    raw = _verified_pep658_bytes(candidate)
    if raw is None:
        raw = _source_archive_files(pool.objects / sha[:2] / sha, filename).get('PKG-INFO')
    probe_required = _source_core_python_gap(raw, target)
    checkpoint = None
    if getattr(pool, 'operation_id', None) is not None:
        evidence = {'archive': sha, 'filename': filename, 'target': target.as_dict(),
                    'runtime': _pip_runtime(({'kind': 'sdist'},), getattr(pool, 'native_inputs', None), target)}
        evidence, checkpoint, previous = _source_metadata_checkpoint(pool, evidence)
        if previous is not None:
            result = previous['metadata']
            Version = _packaging_symbols()[2]
            if (previous['inputs'] != evidence or type(previous.get('compilation_probe')) is not bool
                    or (probe_required and not previous['compilation_probe'])
                    or result['sha256'] != sha or result['url'] != url
                    or result['kind'] != 'sdist' or result['filename'] != filename
                    or _normalized_package_name(result['name']) != _normalized_package_name(candidate['name'])
                    or Version(result['version']) != Version(candidate['version'])
                    or not isinstance(result['build_requirements'], list)
                    or any(not isinstance(group, list) or not all(isinstance(item, str) for item in group)
                           for group in result['build_requirements'])
                    or any(not isinstance(result[field], list)
                           or not all(isinstance(item, str) for item in result[field])
                           for field in ('requirements', 'provides_extra'))
                    or {field: result[field] for field in ('yanked', 'yanked_reason') if field in result}
                    != _candidate_yank_provenance(candidate)):
                raise RuntimeError('source build checkpoint differs from its authenticated inputs')
            if previous['compilation_probe']:
                _require_source_compilation(pool, target, result)
            if not (pool.stage / checkpoint).is_file():
                write_new(pool.stage / checkpoint, json.dumps(previous, sort_keys=True))
            return result
    runtime = _native_pool_runtime(pool)
    python = _native_locked_python(pool, target)
    if python is None:
        raise RuntimeError('source metadata requires a locked target Python')
    root = (runtime['root'] / 'source-metadata' /
            _target_fingerprint(target) / sha)
    root.mkdir(parents=True, exist_ok=True)
    archive = pool.link_verified_object(sha, root / filename)
    _check_legacy_setup_syntax(archive, python, runtime)
    report = root / 'pip-report.json'
    command = [python, '-m', 'pip', 'install', '--use-pep517', '--dry-run',
               '--ignore-installed', '--no-deps', '--report', report,
               archive]
    source_context = {'kind': 'pypi-sdist', 'name': candidate['name'],
                      'version': candidate['version'], 'sha256': sha,
                      'target_python': target.python_full_version}
    observed_builds = _native_metadata_command(
        command, _native_metadata_runtime(pool, target, runtime, source_context), root)
    data = json.loads(report.read_bytes())
    installs = data.get('install')
    if not isinstance(installs, list) or len(installs) != 1:
        raise RuntimeError('native single-source PEP 517 report is incomplete')
    installed = installs[0]
    metadata = installed.get('metadata')
    download = installed.get('download_info') or {}
    if not isinstance(metadata, dict) or not isinstance(download, dict):
        raise RuntimeError('native single-source report has invalid metadata')
    origin = download.get('url')
    location = urllib.parse.urlsplit(origin) if isinstance(origin, str) else None
    if (location is None or location.scheme != 'file' or location.netloc
            or location.query or location.fragment
            or Path(urllib.parse.unquote(location.path)) != archive):
        raise RuntimeError('native single-source report differs from verified CAS input')
    name = metadata.get('name')
    version = metadata.get('version')
    requirements = metadata.get('requires_dist', [])
    extras = metadata.get('provides_extra', [])
    if (not isinstance(name, str)
            or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name)
            or not isinstance(version, str)
            or not isinstance(requirements, list) or not all(isinstance(item, str) for item in requirements)
            or not isinstance(extras, list) or not all(isinstance(item, str) for item in extras)):
        raise RuntimeError('invalid native single-source metadata fields: ' + filename)
    _, _, Version, InvalidVersion, _ = _packaging_symbols()
    try:
        actual_version = Version(version)
        expected_version = Version(candidate['version'])
    except InvalidVersion as exc:
        raise RuntimeError('invalid native single-source version identity: ' + filename) from exc
    normalized_requirements = sorted({normalize_legacy_source_requirement(row)
                                      for row in requirements})
    if (_normalized_package_name(name) != _normalized_package_name(candidate['name'])
            or actual_version != expected_version):
        raise _IncompatibleSourceIdentity(
            f'verified source {filename} (sha256={sha}, Python {target.python_full_version}) '
            f'declares {name!r}=={version!r}, expected '
            f"{candidate['name']!r}=={candidate['version']!r}")
    # The selected package's PEP 517 build environments were inspected before
    # TMPDIR cleanup. Their exact distributions are recursively acquired later.
    result = {'kind': 'sdist', 'name': name, 'version': version,
              'filename': filename, 'url': url, 'sha256': sha,
              'requirements': normalized_requirements,
              'provides_extra': sorted(set(extras)),
              'build_requirements': observed_builds,
              **_candidate_yank_provenance(candidate)}
    probe_required = probe_required or _source_python_classifier_gap(
        metadata.get('classifier', []), metadata.get('requires_python'), target)
    if checkpoint is not None:
        # A metadata receipt is not a compilation receipt. Keep the former
        # even if the required target proof fails or is interrupted.
        write_new(pool.stage / checkpoint, json.dumps({'inputs': evidence, 'metadata': result,
            'compilation_probe': probe_required}, sort_keys=True))
    if probe_required:
        _require_source_compilation(pool, target, result)
    return result


def _native_solver_cache(pool):
    """Share single-flight PyPI metadata and verified source results across groups."""
    with _bounded_lock(pool._state_lock):
        cache = getattr(pool, '_native_verified_solver_cache', None)
        if cache is None:
            cache = {'release_metadata': _SingleFlightCache(),
                     'artifact_metadata': _SingleFlightCache(),
                     'releases': _SingleFlightCache(),
                     'native_source_probe': _native_source_candidate_metadata,
                     'sources_require_locked_python': True}
            pool._native_verified_solver_cache = cache
        return cache


def _native_resolve_registry(pool, target, reqs, constraints, key, *, no_deps=False, preferred_versions=None, materialize=True):
    """Resolve the whole graph using verified PyPI metadata, not pip backtracking.

    The existing conflict-directed backjump solver chooses one globally valid
    candidate per distribution. Wheels are inspected without installation, and
    each source distribution uses one isolated PEP 517 --no-deps metadata hook.
    Large transitive graphs are never passed to a single pip install command.
    The completed artifact graph is independently validated by _write_pip_plan.
    """
    target = _coerce_target(target)
    if _POOL_PROGRESS is None:
        print('[pool] verified registry graph: ' + key + ' (' +
              str(len(set(reqs))) + ' direct requirements)', flush=True)
    cache = _native_solver_cache(pool)
    activity = cache.get('prefetch_controller')
    if activity is not None:
        activity.enter()
    try:
        return _resolve_registry_plan(pool, target, reqs, constraints, key,
                                      no_deps=no_deps, resolver_cache=cache,
                                      materialize=materialize, preferred_versions=preferred_versions)
    finally:
        if activity is not None:
            activity.leave()


def _native_project_requirements(metadata, target, extras):
    """Evaluate local extras once, including self references, for this target.

    Selected local dependencies become roots of separate resolver requests;
    retaining their ``extra`` markers there would silently deactivate them.
    """
    target = _coerce_target(target)
    Requirement = _packaging_symbols()[0]
    project = _normalized_package_name(metadata['name'])
    requirements = [Requirement(normalize_legacy_source_requirement(row))
                    for row in metadata.get('requires_dist') or []]
    selected = set(extras)
    while True:
        before = set(selected)
        for requirement in requirements:
            if (requirement.url is None and _normalized_package_name(requirement.name) == project
                    and _marker_active(requirement, target, selected)):
                if requirement.specifier and not requirement.specifier.contains(metadata['version'], prereleases=True):
                    raise RuntimeError('local self dependency rejects pinned project version')
                selected.update(requirement.extras)
        if selected == before:
            break
    dependencies = set(); remote = set()
    for requirement in requirements:
        if not _marker_active(requirement, target, selected):
            continue
        if requirement.url is None and _normalized_package_name(requirement.name) == project:
            continue
        requirement.marker = None
        if requirement.url is not None:
            reference = vcs_reference(str(requirement))
            if reference is None:
                raise RuntimeError('native project returned an unpinned non-Git direct URL')
            remote.add(reference)
        else:
            dependencies.add(str(requirement))
    return dependencies, remote


def _native_populate_submodules(pool, runtime, mirror, commit, checkout, ancestry=()):
    """Reproduce complete pinned submodule worktrees using local mirrors only.

    Every clone is restricted to the file transport, uses an exact checked
    gitlink, and performs no fetch.  Recursive sources are obtained from their
    pinned origins separately, so an arbitrary build backend cannot trigger an
    implicit upstream checkout through pip.
    """
    from pathlib import Path
    checkout = Path(checkout)
    entries_cache = runtime.setdefault('pinned_submodule_entries', {})
    identity = (str(mirror), commit)
    if identity not in entries_cache:
        entries_cache[identity] = _git_submodule_entries(mirror, commit)
    verified_mirrors = runtime.setdefault('pinned_submodule_mirrors', {})
    git_runtime = {**runtime, 'env': {**runtime['env'], 'GIT_ALLOW_PROTOCOL': 'file'}}
    for name, path, repo, sha in entries_cache[identity]:
        node = (repo, sha)
        if node in ancestry or len(ancestry) >= MAX_VCS_CLOSURE:
            raise RuntimeError('cyclic or unbounded pinned Git submodule checkout')
        relative = Path(path)
        destination = checkout / relative
        if not destination.resolve().is_relative_to(checkout.resolve()):
            raise RuntimeError('pinned submodule escapes its checkout')
        for parent in (checkout, *(checkout.joinpath(*relative.parts[:i])
                                   for i in range(1, len(relative.parts) + 1))):
            if parent.is_symlink():
                raise RuntimeError('pinned submodule path traverses a symlink')
        if node not in verified_mirrors:
            verified_mirrors[node] = mirror_commits(pool.stage, repo, {sha}, label='git-extra')
        source = verified_mirrors[node]
        git_runtime['_native_source_context'] = {
            'kind': 'pinned-git-submodule', 'mirror': str(source), 'commit': sha,
            'checkout': str(destination), 'parent_checkout': str(checkout),
            'parent_commit': commit, 'submodule': path, 'repository': repo}
        # Initialize private worktree configuration so `git submodule status`
        # recognizes the checkout as initialized, not merely present on disk.
        # The override never modifies the authenticated upstream .gitmodules.
        _native_run(['git', '-C', checkout, 'config', '--local',
                     'submodule.' + name + '.url', str(source)], git_runtime)
        _native_run(['git', '-C', checkout, 'config', '--local',
                     'submodule.' + name + '.update', 'checkout'], git_runtime)
        # -c takes precedence even if the child clone has unexpected config.
        # GIT_ALLOW_PROTOCOL=file blocks every network transport in child Git.
        _native_run([
            'git', '-c', 'submodule.' + name + '.url=' + str(source),
            '-c', 'submodule.' + name + '.update=checkout',
            '-C', checkout, 'submodule', 'update', '--init', '--no-fetch',
            '--', path,
        ], git_runtime)
        actual = _native_run(['git', '-C', destination, 'rev-parse', 'HEAD'], git_runtime).decode().strip()
        if actual != sha:
            raise RuntimeError('materialized Git submodule differs from pinned gitlink: ' + path)
        _native_populate_submodules(pool, runtime, source, sha, destination, (*ancestry, node))

def _native_checkpoint(pool, relative):
    for origin in (pool.stage, *getattr(pool, 'checkpoint_sources', ())):
        path = origin / relative
        if path.is_symlink() or not path.resolve().is_relative_to(origin.resolve()):
            raise RuntimeError('unsafe native metadata checkpoint')
        if path.is_file():
            return json.loads(path.read_bytes())
    return None


def _pip_checkpoint_scope(pool, kind):
    # Sources are sealed for the duration of a worker. Share one comparison
    # across all its tasks, without binding the result to that worker's ID.
    with _bounded_lock(_NATIVE_POOL_LOCK):
        scopes = getattr(pool, '_pip_checkpoint_scopes', None)
        if scopes is None:
            scopes = pool._pip_checkpoint_scopes = {}
        if kind not in scopes:
            with _registered_operation('checkpoint computation identity ' + kind):
                path = Path(__file__).with_name('pip_checkpoint_identity.py')
                spec = importlib.util.spec_from_file_location('pool_pip_checkpoint_identity', path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                scopes[kind] = module.scoped_identity(
                    path.resolve().parents[1], kind, getattr(pool, 'checkpoint_sources', ()),
                    _checkpoint_identity_module())
        return scopes[kind]


def _legacy_checkpoint_key(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _scoped_checkpoint_key(value):
    return hashlib.sha256(_planned_json(value)).hexdigest()


def _persistent_computation_result(kind, identity):
    root = Path(__file__).resolve().parents[1]
    directory = root / 'checkpoint-results'
    if not directory.exists() and not directory.is_symlink():
        if (root / 'checkpoint-history.json').exists():
            raise RuntimeError('missing broker-admitted computation results')
        return None
    folder = directory / kind
    for path in (directory, folder):
        if path.is_symlink() or not path.is_dir() or path.stat().st_uid != 0 or path.stat().st_mode & 0o222:
            raise RuntimeError('unsealed computation result directory')
    path = folder / (identity + '.json')
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o222:
        raise RuntimeError('unsealed computation result receipt')
    return json.loads(path.read_bytes())


def _recipe_checkpoint(pool, inputs):
    computation, historical = _pip_checkpoint_scope(pool, 'static-recipes')
    identity = _scoped_checkpoint_key([computation, inputs])
    relative = Path('metadata/static-recipes') / (identity + '.json')
    row = _native_checkpoint(pool, relative)
    stored = _persistent_computation_result('static-recipes', identity)
    if stored is not None:
        row = _agree_checkpoint(row, stored)
    if row is None:
        for origin, operation in historical:
            old = _legacy_checkpoint_key([operation, *inputs])
            previous = _checkpoint_from_origin(origin, relative.with_name(old + '.json'))
            if previous is None:
                continue
            if previous['identity'] != old or previous['task'] != inputs[0] or previous['issues']:
                raise RuntimeError('historical static recipe differs from its admitted inputs')
            row = _agree_checkpoint(row, {**previous, 'identity': identity})
    return identity, relative, row


def _solution_checkpoint(pool, inputs):
    computation, historical = _pip_checkpoint_scope(pool, 'pip-solutions')
    identity = _scoped_checkpoint_key([computation, inputs])
    relative = Path('metadata/pip-solutions') / (identity + '.json')
    # Different signed OS closures can legitimately produce different source
    # metadata. Preserve the existing refresh path, but prefer an exact
    # runtime and reject conflicting outcomes for the same runtime.
    records = []
    for origin in (pool.stage, *getattr(pool, 'checkpoint_sources', ())):
        value = _checkpoint_from_origin(origin, relative)
        if value is not None:
            if value['identity'] != identity:
                raise RuntimeError('retained Pip solution identity differs')
            records.append(value)
    for origin, operation in historical:
        old = _legacy_checkpoint_key([operation, *inputs])
        value = _checkpoint_from_origin(origin, relative.with_name(old + '.json'))
        if value is not None:
            if value['identity'] != old:
                raise RuntimeError('historical Pip solution identity differs')
            records.append({**value, 'identity': identity})
    exact, by_runtime = None, {}
    target = _coerce_target(inputs[1])
    native_inputs = getattr(pool, 'native_inputs', None)
    runtimes = [_resolver_runtime_identity()]
    dynamic = _pip_runtime(({'kind': 'sdist'},), native_inputs, target)
    if dynamic != runtimes[0]:
        runtimes.append(dynamic)
    for runtime in runtimes:
        value = _persistent_computation_result('pip-solutions', _scoped_checkpoint_key([identity, runtime]))
        if value is not None:
            if value['identity'] != identity or value['runtime'] != runtime:
                raise RuntimeError('persistent Pip solution identity differs')
            records.append(value)
    refreshable = []
    for value in records:
        if set(value) != {'identity', 'packages', 'runtime'}:
            raise RuntimeError('invalid retained Pip solution receipt')
        key = _scoped_checkpoint_key(value['runtime'])
        by_runtime[key] = _agree_checkpoint(by_runtime.get(key), value)
        native = _pip_graph_inputs(value['packages'], getattr(pool, 'native_inputs', None))
        runtime = _pip_runtime(value['packages'], native, target)
        recorded = value['runtime']
        if recorded == runtime:
            exact = _agree_checkpoint(exact, value)
        elif ('target_metadata_os_sha256' in recorded
              and recorded == {**runtime, 'target_metadata_os_sha256': recorded['target_metadata_os_sha256']}):
            if value not in refreshable:
                refreshable.append(value)
    # When no exact proof exists, a single earlier OS-specific observation can
    # be revalidated by the existing metadata refresh. Ambiguous observations
    # are not a proof of the current solve.
    if exact is None and len(refreshable) == 1:
        exact = refreshable[0]
    return identity, relative, exact


def _compilation_checkpoint(pool, legacy):
    computation, _historical = _pip_checkpoint_scope(pool, 'source-compilations')
    identity = {key: value for key, value in legacy.items() if key != 'operation_id'}
    identity['computation'] = computation
    relative = Path('metadata/source-compilations') / (_scoped_checkpoint_key(identity) + '.json')
    return identity, relative, _compilation_receipt(pool, identity, relative)


def _compilation_receipt(pool, identity, relative):
    computation, historical = _pip_checkpoint_scope(pool, 'source-compilations')
    if identity['computation'] != computation:
        raise RuntimeError('source compilation computation identity differs')
    previous = _native_checkpoint(pool, relative)
    native = relative.name.endswith('-native.json')
    kind = 'source-compilation-native' if native else 'source-compilations'
    stored = _persistent_computation_result(kind, _scoped_checkpoint_key(identity))
    if stored is not None:
        previous = _agree_checkpoint(previous, stored)
    if previous is None:
        for origin, operation in historical:
            old = {key: value for key, value in identity.items() if key != 'computation'}
            old['operation_id'] = operation
            suffix = '-native.json' if relative.name.endswith('-native.json') else '.json'
            value = _checkpoint_from_origin(origin, relative.with_name(_scoped_checkpoint_key(old) + suffix))
            if value is None:
                continue
            if value['inputs'] != old:
                raise RuntimeError('historical source compilation inputs differ')
            previous = _agree_checkpoint(previous, {**value, 'inputs': identity})
    return previous


def _compilation_native_checkpoint(pool, identity, native_path):
    return _compilation_receipt(pool, identity, native_path)


def _source_metadata_checkpoint(pool, legacy):
    computation, historical = _pip_checkpoint_scope(pool, 'source-builds')
    evidence = {**legacy, 'computation': computation}
    relative = Path('metadata/source-builds') / (_scoped_checkpoint_key(evidence) + '.json')
    previous = _native_checkpoint(pool, relative)
    stored = _persistent_computation_result('source-builds', relative.stem)
    if stored is not None:
        previous = _agree_checkpoint(previous, stored)
    if previous is None:
        old = relative.with_name(_legacy_checkpoint_key(legacy) + '.json')
        for origin, _operation in historical:
            value = _checkpoint_from_origin(origin, old)
            if value is None:
                continue
            if value['inputs'] != legacy:
                raise RuntimeError('historical source metadata inputs differ')
            previous = _agree_checkpoint(previous, {**value, 'inputs': evidence})
    return evidence, relative, previous


def _persist_native_observation(pool, operation, demand, aggregate, required):
    observed = _native_requirement_paths(demand.requirements)
    if not observed:
        raise RuntimeError('empty native metadata observation')
    if any(key in aggregate and aggregate[key] != paths for key, paths in observed.items()):
        raise RuntimeError('conflicting native metadata observations for ' + operation)
    batch = _native_request_batch(observed, demand.optional)
    if getattr(pool, 'operation_id', None) is not None:
        identity = hashlib.sha256(operation.encode()).hexdigest()
        evidence = {'operation': operation, **batch, 'context': demand.context,
                    'detail': demand.detail, 'header_failures': list(demand.header_failures)}
        write_new(pool.stage / 'metadata/native-observations' / (identity + '.json'),
                  json.dumps(evidence, sort_keys=True))
        if demand.context is not None or demand.detail is not None:
            print('[pool] native observation evidence: ' + json.dumps(evidence, sort_keys=True), file=sys.stderr, flush=True)
    required.update(observed.keys() - set(batch['optional']))
    aggregate.update(observed)


def _local_project_computation(pool):
    with _bounded_lock(_NATIVE_POOL_LOCK):
        current = getattr(pool, '_local_project_computation', None)
        if current is None:
            with _registered_operation('local project computation identity'):
                root = Path(__file__).resolve().parents[1]
                base = _checkpoint_identity_module()
                path = Path(__file__).with_name('pip_checkpoint_identity.py')
                spec = importlib.util.spec_from_file_location('pool_local_checkpoint_identity', path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                contract, _, _ = module._source_contract(root, base)
                external = {relative: base._read(root, relative) for relative in
                            (*base._COMMON, base.ADAPTER + 'conda-lock.json')}
                graph = base.component_graph(base._read(root, base.WORKER), external,
                                             ('_native_local_metadata',))
                golden = root / 'golden-dependency.json'
                current = {'schema': 1, 'component': 'local-projects',
                           'graph': base._digest(base._canonical(graph)),
                           'sources': {relative: base._digest(base._read(root, relative))
                                       for relative in contract if relative != base.WORKER},
                           'golden': json.loads(base._read(root, 'golden-dependency.json'))
                                     if golden.exists() else None}
                if (root / 'checkpoint-history.json').exists() and current['golden'] is None:
                    raise RuntimeError('missing admitted local project target')
                pool._local_project_computation = current
        return current


def _local_project_git_inputs(pool, runtime, mirror, commit):
    """Bind the pinned source plus the Git ref population visible to build hooks."""
    cache = runtime.setdefault('pinned_submodule_mirrors', {})

    def collect(mirror, commit, ancestry):
        mirror = Path(mirror)
        if (not mirror.is_relative_to(pool.stage) or mirror.is_symlink()
                or not mirror.is_dir() or not COMMIT.fullmatch(commit)):
            raise RuntimeError('invalid pinned local project source')
        actual = invoke(['git', '--git-dir', mirror, 'rev-parse', '--verify', commit + '^{commit}'], capture=True).strip()
        if actual != commit:
            raise RuntimeError('local project commit differs from pinned input')
        children = []
        for name, path, repo, sha in _git_submodule_entries(mirror, commit):
            node = (repo, sha)
            if node in ancestry or len(ancestry) >= MAX_VCS_CLOSURE:
                raise RuntimeError('cyclic or unbounded local project Git inputs')
            if node not in cache:
                cache[node] = mirror_commits(pool.stage, repo, {sha}, label='git-extra')
            children.append((name, path, repo, collect(cache[node], sha, (*ancestry, node))))
        return mirror, commit, children

    def snapshot(node):
        mirror, commit, children = node
        refs = invoke(['git', '--git-dir', mirror, 'for-each-ref',
                       '--format=%(objectname) %(refname)'], capture=True).splitlines()
        if any(not re.fullmatch(r'[0-9a-f]{40} refs/[^\s]+', row) for row in refs):
            raise RuntimeError('invalid local project Git ref population')
        head = (mirror / 'HEAD').read_text().strip()
        if not re.fullmatch(r'(?:ref: refs/[^\s]+|[0-9a-f]{40})', head):
            raise RuntimeError('invalid local project Git HEAD')
        return {'mirror': mirror.relative_to(pool.stage).as_posix(), 'commit': commit,
                'refs': sorted(refs), 'head': head, 'submodules': [
                    {'name': name, 'path': path, 'repo': repo, 'source': snapshot(child)}
                    for name, path, repo, child in children]}

    # Complete the recursive population before reading any refs. Two gitlinks
    # into the same repository must see the same frozen ref population.
    return snapshot(collect(mirror, commit, ()))


def _local_project_receipt(pool, inputs, identity, checkpoint):
    saved = _native_checkpoint(pool, checkpoint)
    stored = _persistent_computation_result('local-projects', identity)
    if stored is not None:
        saved = _agree_checkpoint(saved, stored)
    if saved is not None:
        if set(saved) != {'inputs', 'metadata'} or saved['inputs'] != inputs:
            raise RuntimeError('local project checkpoint inputs differ')
        return saved['metadata']
    return None


def _native_local_metadata(pool, target, mirror, commit, commands, extras, *, task_id=None,
                           defer_build_closures=False, build_roots=None):
    """Evaluate exact pinned local build metadata, concurrently per source identity.

    Immutable checkouts, pip reports and PEP 517 TMPDIRs are identity-private.
    Share only fully successful results. Identical concurrent requests wait on
    one owner; failures are propagated to waiters but never cached as results.
    """
    target = _coerce_target(target)
    mirror_path = Path(mirror)
    source_identity = (mirror_path.relative_to(pool.stage).as_posix()
                       if mirror_path.is_relative_to(pool.stage) else str(mirror_path))
    runtime = _native_pool_runtime(pool)
    inputs = {'mirror': source_identity, 'commit': commit, 'target': target.as_dict(),
              'commands': commands, 'extras': sorted(extras),
              'runtime': _pip_runtime(({'kind': 'sdist'},), getattr(pool, 'native_inputs', None), target)}
    persistent = getattr(pool, 'operation_id', None) is not None
    if persistent:
        inputs['computation'] = _local_project_computation(pool)

    def result(record):
        if build_roots is not None:
            build_roots.update(record[2])
        return set(record[0]), set(record[1])

    # Keep the admitted refs and the private checkout consistent. Release the
    # source lock before interpreter preparation or executing a build backend.
    with runtime['submodule_lock']:
        if persistent:
            inputs['git'] = _local_project_git_inputs(pool, runtime, mirror, commit)
        identity = _scoped_checkpoint_key(inputs)
        checkpoint = Path('metadata/local-projects') / (identity + '.json')
        with _bounded_lock(_NATIVE_POOL_LOCK):
            completed = runtime.setdefault('local_metadata', {})
            cached = completed.get(identity)
            if cached is not None:
                return result(cached)
            inflight = runtime.setdefault('local_metadata_inflight', {})
            pending = inflight.get(identity)
            owner = pending is None
            if owner:
                pending = _OwnedFuture()
                inflight[identity] = pending
        if owner:
            try:
                evidence = _local_project_receipt(pool, inputs, identity, checkpoint) if persistent else None
                if evidence is None:
                    checkout = runtime['root'] / 'local-sources' / identity
                    checkout.parent.mkdir(exist_ok=True)
                    source_context = {
                        'kind': 'pinned-git-checkout', 'mirror': str(mirror), 'commit': commit,
                        'checkout': str(checkout), 'source_identity': identity, 'initiating_task': task_id}
                    git_runtime = {**runtime, '_native_source_context': source_context}
                    _native_run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(mirror), str(checkout)], git_runtime)
                    _native_run(['git', '-C', str(checkout), 'checkout', '--quiet', '--detach', commit], git_runtime)
                    _native_populate_submodules(pool, runtime, mirror, commit, checkout)
                    if persistent and _local_project_git_inputs(pool, runtime, mirror, commit) != inputs['git']:
                        raise RuntimeError('local project Git refs changed during checkout')
            except BaseException as error:
                pending.set_exception(error)
                raise
    if not owner:
        return result(_shared_future_result(pending))
    try:
        if evidence is None:
            python = _native_locked_python(pool, target)
            if python is None:
                raise RuntimeError('local project metadata requires a locked target interpreter')
            for entry in checkout.rglob('*'):
                if (not entry.is_file() or entry.is_symlink() or entry.stat().st_size > MAX_SOURCE
                        or entry.name not in {'setup.py', 'setup.cfg', 'pyproject.toml'}):
                    continue
                rel = entry.relative_to(checkout).as_posix()
                try:
                    old = entry.read_text()
                except UnicodeError:
                    continue
                updated = transformed_source('metadata', rel, old, commands)
                if updated is not None and updated != old:
                    entry.write_text(updated)
            report = runtime['root'] / 'plans' / ('local-' + identity + '.json')
            report.parent.mkdir(parents=True, exist_ok=True)
            argv = [python, '-m', 'pip', 'install', '--use-pep517', '--dry-run',
                    '--ignore-installed', '--no-deps', '--report', report,
                    str(checkout) + ('[' + ','.join(sorted(extras)) + ']' if extras else '')]
            backend_file = checkout / 'pyproject.toml'
            if backend_file.is_symlink():
                source_context['pyproject_status'] = 'symlink'
            elif backend_file.is_file():
                try:
                    if backend_file.stat().st_size > MAX_SOURCE:
                        source_context['pyproject_status'] = 'exceeds_source_size_limit'
                    else:
                        metadata = tomllib.loads(backend_file.read_text())
                        build_system = metadata.get('build-system')
                        if isinstance(build_system, dict):
                            source_context['declared_backend'] = build_system.get('build-backend')
                        else:
                            source_context['build_system_declaration'] = type(build_system).__name__
                except (OSError, ValueError, UnicodeError) as exc:
                    source_context['pyproject_read_error'] = str(exc)
            else:
                source_context['declared_backend'] = None
            observed = _native_metadata_command(
                argv, _native_metadata_runtime(pool, target, runtime, source_context), report.parent)
            report_data = json.loads(report.read_text())
            installs = report_data.get('install') or []
            if len(installs) != 1:
                raise RuntimeError('local project metadata produced an ambiguous plan')
            dependencies, remote = _native_project_requirements(installs[0]['metadata'], target, extras)
            evidence = {'dependencies': sorted(dependencies), 'vcs': sorted(remote), 'build_requirements': observed}
        if (not isinstance(evidence, dict) or set(evidence) != {'dependencies', 'vcs', 'build_requirements'}
                or any(not isinstance(evidence[key], list)
                       or not all(isinstance(item, str) for item in evidence[key])
                       for key in ('dependencies', 'vcs'))):
            raise RuntimeError('invalid native project metadata checkpoint')
        observed_roots = set()
        _native_acquire_build_dependencies(pool, target, [
            {'kind': 'sdist', 'build_requirements': evidence['build_requirements']}],
            defer=defer_build_closures, build_roots=observed_roots)
        if persistent and not (pool.stage / checkpoint).is_file():
            write_new(pool.stage / checkpoint, _planned_json({'inputs': inputs, 'metadata': evidence}))
        frozen = (frozenset(evidence['dependencies']), frozenset(evidence['vcs']), frozenset(observed_roots))
    except BaseException as error:
        # Preserve the failing Future for the rest of this acquisition attempt.
        # Restarting an identical failed checkout in-place would collide with
        # its existing scratch and could disguise the original failure.
        pending.set_exception(error)
        raise
    else:
        with _bounded_lock(_NATIVE_POOL_LOCK):
            completed[identity] = frozen
            inflight.pop(identity, None)
        pending.set_result(frozen)
        return result(frozen)


def _static_native_local_metadata(*args, **kwargs):
    """Share identity-private native metadata builds without a global I/O lock."""
    return _native_local_metadata(*args, **kwargs)


def _native_close(pool):
    runtime = getattr(pool, '_native_runtime', None)
    if runtime is not None:
        progress = runtime.get('_pip_byte_progress')
        if progress is not None:
            progress.close()
        runtime['context'].cleanup()
        pool._native_runtime = None
    # Only the successful acquisition path calls _native_close. Do not carry
    # disposable pip response-cache bytes into published dependency inventory.
    cache = pool.stage / 'pip-http-cache'
    if cache.is_symlink():
        raise RuntimeError('unsafe native pip cache cleanup path')
    if cache.is_dir():
        shutil.rmtree(cache)

@_supervised_operation
def _validate_pip_plan_graph(plan, *, native_inputs=None, migrate=False, resolver_runtime=None):
    """Independently check the complete recorded graph before checkpoint/reuse."""
    target=_coerce_target(plan['target'])
    packages = plan['packages']
    runtime = _pip_runtime(packages, native_inputs, target, resolver_runtime=resolver_runtime)
    recorded = plan.get('resolver_policy', {})
    if migrate and isinstance(native_inputs, dict) and any(row['kind'] == 'sdist' for row in packages):
        if (target.python_artifact_sha256 is None
                and recorded.get('runtime', {}).get('target_metadata_os_sha256') == native_inputs['legacy']):
            runtime = {**runtime, 'target_metadata_os_sha256': native_inputs['legacy']}
    if migrate and not any(row['kind'] == 'sdist' for row in packages):
        historical = recorded.get('runtime', {}).get('target_metadata_os_sha256')
        if historical is not None and SHA.fullmatch(str(historical)):
            runtime = {**runtime, 'target_metadata_os_sha256': historical}
    expected_policy={'schema':PIP_PLAN_SCHEMA,'name':PIP_RESOLVER_POLICY,
                     'target_fingerprint':_target_fingerprint(target),'runtime':runtime}
    if recorded != expected_policy:
        raise ValueError('pip checkpoint resolver policy/runtime differs')
    if type(plan.get('no_deps')) is not bool:raise ValueError('invalid pip checkpoint no_deps')
    for field in ('requested','constraints'):
        if not isinstance(plan.get(field),list) or not all(isinstance(row,str) for row in plan[field]):
            raise ValueError('invalid pip checkpoint '+field)
    constraints=_constraint_map(plan['constraints'],target)
    records={}
    for row in plan['packages']:
        name=_normalized_package_name(row['name'])
        if name in records:raise ValueError('duplicate package in pip closure: '+name)
        if not isinstance(row.get('requirements'),list) or not all(isinstance(raw,str) for raw in row['requirements']):
            raise ValueError('invalid pip closure dependency metadata')
        records[name]=row
    pending=[_parse_registry_requirement(raw) for raw in plan['requested']]
    pending=[req for req in pending if _marker_active(req,target)]
    extras=defaultdict(set);expanded={};reached=set()
    while pending:
        req=pending.pop();name=_normalized_package_name(req.name)
        record=records.get(name)
        if record is None or not _candidate_satisfies(record,[req],constraints.get(name,[])):
            raise ValueError('pip closure does not satisfy '+str(req))
        reached.add(name);extras[name].update(req.extras)
        active=frozenset(extras[name])
        if expanded.get(name)==active:continue
        expanded[name]=active
        if plan['no_deps']:continue
        for raw in record['requirements']:
            dep=_parse_registry_requirement(raw)
            if _marker_active(dep,target,active):pending.append(dep)
    if reached!=set(records):raise ValueError('pip closure has unreferenced packages')


def _pip_plan_artifact_shas(plan, *, native_inputs=None, migrate=False, legacy_runtime=None, resolver_runtime=None):
    if not isinstance(plan,dict) or plan.get('optional_failed'):
        raise ValueError('pip plan is not a successful reusable closure')
    packages=plan.get('packages')
    if not isinstance(packages,list):
        raise ValueError('pip plan has invalid package artifacts')
    shas=[]
    for row in packages:
        if (not isinstance(row,dict) or row.get('kind') not in {'wheel','sdist'}
                or not isinstance(row.get('name'),str) or not isinstance(row.get('version'),str)
                or not isinstance(row.get('filename'),str) or Path(row['filename']).name!=row['filename']
                or not SHA.fullmatch(str(row.get('sha256','')))):
            raise ValueError('invalid pip package artifact row')
        shas.append(row['sha256'])
    required_builds = set()
    build_runtime = legacy_runtime if legacy_runtime is not None else resolver_runtime
    if build_runtime is None:
        build_runtime = _resolver_runtime_identity()
    for row in packages:
        for requirements in row.get('build_requirements', []):
            if requirements:
                required_builds.add(_pip_group_key(plan['target'], requirements, (), False, None,
                                                   build_runtime))
    if required_builds != set(plan.get('build_plans', {})):
        raise ValueError('pip checkpoint omits or adds observed build dependency plans')
    _validate_pip_plan_graph(plan, native_inputs=native_inputs, migrate=migrate,
                             resolver_runtime=resolver_runtime)
    return shas


def _marker_active(requirement,target,extras=()):
    if requirement.marker is None:return True
    # Extras add requirements to the base distribution; they cannot remove its
    # dependencies, including explicit `extra == ""` metadata.
    contexts=sorted({'', *extras})
    for extra in contexts:
        env=dict(target.markers);env['extra']=extra
        try:
            if requirement.marker.evaluate(env):return True
        except Exception as exc:
            raise RuntimeError('unable to evaluate PEP 508 marker: '+str(requirement)) from exc
    return False


def _parse_registry_requirement(value):
    Requirement,_,_,_,_=_packaging_symbols()
    normalized=normalize_legacy_source_requirement(str(value))
    try:req=Requirement(normalized)
    except Exception as exc:raise RuntimeError('invalid registry requirement: '+str(value)) from exc
    if req.url:raise RuntimeError('registry resolver does not accept direct URLs: '+str(value))
    return req


def _constraint_map(rows,target):
    result=defaultdict(list)
    for row in sorted(set(rows)):
        req=_parse_registry_requirement(row)
        if not _marker_active(req,target):continue
        result[_normalized_package_name(req.name)].append(req)
    return result


def _wheel_rank(filename,target):
    try:_name,_version,_build,tags=_parse_wheel_filename(filename)
    except Exception:return None
    order={tag:index for index,tag in enumerate(target.tags)}
    ranks=[order[str(tag)] for tag in tags if str(tag) in order]
    return min(ranks) if ranks else None


def _requires_python_compatible(raw, target_python):
    """Check the target against PyPI's declared Requires-Python without guessing.

    Historical registries contain versions quoted as strings, e.g. >= '2.7',
    inclusive lower-bound wildcards such as >=3.5.*, and numeric prefix
    equality/exclusion wildcards missing the separator before the asterisk.
    Only these precise syntactic anomalies are normalized. The full conjunction is
    then parsed and evaluated by packaging; any other invalidity is fatal.
    """
    _, SpecifierSet, _, _, _ = _packaging_symbols()
    if not isinstance(raw, str) or not raw.strip():
        raise RuntimeError('invalid Requires-Python metadata: ' + repr(raw))
    value = raw.strip()
    try:
        spec = SpecifierSet(value)
    except ValueError as exc:
        pieces = []
        changed = False
        for part in value.split(','):
            token = part.strip()
            # The quote must surround the *whole* version operand. Matching
            # quotation marks and no embedded whitespace, escapes or extra
            # suffixes prevent discarding meaningful constraints.
            quoted = re.fullmatch(
                r'''(===|~=|==|!=|<=|>=|<|>)\s*(['"])([^\s'"\\,]+)\2''', token)
            if quoted is not None:
                normalized = quoted.group(1) + quoted.group(3)
                try:
                    # A quoted operand is accepted ONLY if the unquoted
                    # comparator has legitimate packaging syntax. The old
                    # inclusive wildcard exception is checked separately.
                    SpecifierSet(normalized)
                except ValueError:
                    if (re.fullmatch(r'>=\s*\d+(?:\.\d+)*\.\*', normalized) is None
                            and re.fullmatch(r'(?:==|!=)\s*\d+(?:\.\d+)*\*', normalized) is None):
                        raise RuntimeError('invalid Requires-Python metadata: ' + repr(value)) from exc
                token = normalized
                changed = True
            inclusive_lower = re.fullmatch(r'>=\s*(\d+(?:\.\d+)*)\.\*', token)
            if inclusive_lower is not None:
                token = '>=' + inclusive_lower.group(1)
                changed = True
            prefix = re.fullmatch(r'(==|!=)\s*(\d+(?:\.\d+)*)\*', token)
            if prefix is not None:
                token = prefix.group(1) + prefix.group(2) + '.*'
                changed = True
            pieces.append(token)
        if not changed:
            raise RuntimeError('invalid Requires-Python metadata: ' + repr(value)) from exc
        try:
            spec = SpecifierSet(','.join(pieces))
        except ValueError as malformed:
            raise RuntimeError('invalid Requires-Python metadata: ' + repr(value)) from malformed
    return spec.contains(target_python, prereleases=True)


def _release_artifacts(name,version,files,target,*,allow_yanked=False):
    """Return deterministic compatible artifacts for one release, wheel first.

    PyPI contains historical release buckets with files whose filename identity
    belongs to a neighbouring release.  Such files are not candidates for this
    release.  Apply target-wheel admission before interpreting metadata so an
    irrelevant foreign-platform wheel cannot poison an otherwise valid project.
    """
    _,SpecifierSet,Version,_,_=_packaging_symbols()
    release_version=Version(version);python=Version(target.python_full_version)
    wheels=[];sources=[]
    if not isinstance(files,list):return []
    for item in files:
        if not isinstance(item,dict) or item.get('yanked') is True and not allow_yanked:continue
        sha=str((item.get('digests') or {}).get('sha256',''))
        url=item.get('url');filename=str(item.get('filename') or '')
        if not SHA.fullmatch(sha) or not isinstance(url,str):continue
        parsed=urllib.parse.urlsplit(url)
        if parsed.scheme!='https' or parsed.hostname!='files.pythonhosted.org':continue
        packagetype=item.get('packagetype')
        if packagetype=='bdist_wheel' and filename.endswith('.whl'):
            try:
                wheel_name,wheel_version,_,tags=_parse_wheel_filename(filename)
            except ValueError:
                continue
            order={tag:index for index,tag in enumerate(target.tags)}
            ranks=[order[str(tag)] for tag in tags if str(tag) in order]
            if not ranks:
                continue
            if (_normalized_package_name(wheel_name)!=_normalized_package_name(name)
                    or wheel_version!=release_version):
                continue
            requires_python=item.get('requires_python')
            if requires_python is not None and requires_python != '':
                if not _requires_python_compatible(requires_python,python):continue
            wheels.append((min(ranks),filename,item))
            continue
        if packagetype=='sdist':
            try:
                source_name,source_version=_parse_sdist_filename(filename)
            except ValueError:
                pass
            else:
                if (_normalized_package_name(source_name)!=_normalized_package_name(name)
                        or source_version!=release_version):
                    continue
            requires_python=item.get('requires_python')
            if requires_python is not None and requires_python != '':
                if not _requires_python_compatible(requires_python,python):continue
            rank=0 if filename.endswith('.tar.gz') else 1 if filename.endswith('.zip') else 2
            sources.append((rank,filename,item))
    wheels.sort(key=lambda row:(row[0],row[1]));sources.sort(key=lambda row:(row[0],row[1]))
    return ([{'kind':'wheel','name':name,'version':version,'filename':filename,'item':item}
             for _,filename,item in wheels]
            or [{'kind':'sdist','name':name,'version':version,'filename':filename,'item':item}
                for _,filename,item in sources])


def _registry_release_candidates(name,target,cache=None,*,allow_yanked=False):
    """Cache target-compatible artifacts; distinguish active/yanked candidate sets.

    Yanked versions are never considered while an active candidate meets the
    actual target and constraints (PEP 592). Cache keys encode this policy.
    """
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    target=_coerce_target(target)
    cache_key=(_normalized_package_name(name),_target_fingerprint(target),bool(allow_yanked))
    def load():
        project=_pypi_json('https://pypi.org/pypi/'+urllib.parse.quote(name,safe='')+'/json')
        releases=project.get('releases')
        if not isinstance(releases,dict):raise RuntimeError('PyPI project has no releases: '+name)
        result=[]
        for text,files in releases.items():
            try:version=Version(text)
            except InvalidVersion:continue
            artifacts=_release_artifacts(name,text,files,target,allow_yanked=allow_yanked)
            if artifacts:result.append((version,artifacts[0]))
        return tuple(sorted(result,key=lambda row:row[0]))
    return _memo_get_or_compute(cache,cache_key,load)


def _exact_registry_pin(requirements,constraints):
    """Return one literal exact pin only when the full active specifier set accepts it."""
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    pins=[]
    for req in [*requirements,*constraints]:
        for specifier in req.specifier:
            if specifier.operator=='==' and '*' not in specifier.version:
                pins.append(specifier.version)
    if len(set(pins))!=1:return None
    text=pins[0]
    try:version=Version(text)
    except InvalidVersion:return None
    if any(req.specifier and not req.specifier.contains(version,prereleases=None)
           for req in [*requirements,*constraints]):
        return None
    return text


def _registry_exact_release_candidate(name,version_text,target,cache=None):
    """Resolve an exact pin from its release endpoint without downloading the full project index."""
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    target=_coerce_target(target)
    cache_key=('exact',_normalized_package_name(name),version_text,_target_fingerprint(target))
    def load():
        stored_version,payload=_pypi_exact_release(name,version_text)
        info=payload['info'];files=payload['urls']
        artifacts=_release_artifacts(name,stored_version,files,target,allow_yanked=True)
        if not artifacts:return tuple()
        artifact={**artifacts[0], '_release_info':{
            'requires_dist':info.get('requires_dist'),
            'provides_extra':info.get('provides_extra')}}
        return ((Version(stored_version),artifact),)
    return _memo_get_or_compute(cache,cache_key,load)


class _PipVersionAdmissionCache:
    """Bounded single-flight candidate masks shared by independent closure workers."""

    def __init__(self, limit):
        from collections import OrderedDict
        if type(limit) is not int or limit < 1:
            raise RuntimeError('invalid versioned Pip admission cache budget')
        self.limit = limit
        self.lock = threading.Lock()
        self.values = OrderedDict()
        self.pending = {}
        self.bytes = 0

    def mask(self, universe, specifier, prereleases):
        # Strongly retain the immutable release universe until eviction so an
        # object ID can never be reused while its mask is still indexed.
        spelling = str(specifier)
        key = (id(universe), spelling, bool(prereleases))
        with self.lock:
            existing = self.values.get(key)
            if existing is not None:
                if existing[0] is not universe:
                    raise RuntimeError('Pip version admission identity collision')
                self.values.move_to_end(key)
                return existing[1]
            pending = self.pending.get(key)
            owner = pending is None
            if owner:
                pending = (universe, _OwnedFuture())
                self.pending[key] = pending
            elif pending[0] is not universe:
                raise RuntimeError('Pip admission computation identity collision')
        if not owner:
            return _shared_future_result(pending[1])
        try:
            packed = bytearray((len(universe) + 7) // 8)
            for index, (version, _artifact) in enumerate(universe):
                if specifier.contains(version, prereleases=bool(prereleases)):
                    packed[index >> 3] |= 1 << (index & 7)
            mask = int.from_bytes(packed, 'little')
            charge = (sys.getsizeof(mask) + sys.getsizeof(key) +
                      sys.getsizeof(spelling) + sys.getsizeof(universe))
        except BaseException as exc:
            with self.lock:
                self.pending.pop(key)
            pending[1].set_exception(exc)
            raise
        with self.lock:
            if charge <= self.limit:
                while self.values and self.bytes + charge > self.limit:
                    _discarded, (_universe, _mask, used) = self.values.popitem(last=False)
                    self.bytes -= used
                self.values[key] = (universe, mask, charge)
                self.bytes += charge
            self.pending.pop(key)
        pending[1].set_result(mask)
        return mask


def _admitted_pip_versions(pool, universe, specifiers):
    """Exact SpecifierSet.filter semantics without stacked generator pipelines.

    For a nonempty SpecifierSet, packaging uses the set-wide prerelease policy
    for every individual specifier, so admission is the intersection of their
    predicates. An empty set retains packaging's special prerelease behavior.
    """
    if not specifiers:
        allowed = set(specifiers.filter((row[0] for row in universe), prereleases=None))
        return [row for row in universe if row[0] in allowed]
    with _bounded_lock(pool._state_lock):
        cache = getattr(pool, '_pip_version_admission_cache', None)
        if cache is None:
            policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
            if policy.is_symlink() or not policy.is_file():
                raise RuntimeError('missing versioned Pip admission cache policy')
            with policy.open('rb') as stream:
                limit = tomllib.load(stream)['acquisition']['pip_solver_cache_max_bytes']
            cache = _PipVersionAdmissionCache(limit)
            pool._pip_version_admission_cache = cache
    candidates = (1 << len(universe)) - 1
    prereleases = bool(specifiers.prereleases)
    for specifier in specifiers:
        candidates &= cache.mask(universe, specifier, prereleases)
        if not candidates:
            return []
    return [row for index, row in enumerate(universe) if candidates & (1 << index)]


def _candidate_versions(pool,name,requirements,constraints,target,release_cache=None,preferred_versions=None,*,include_all=False):
    _,SpecifierSet,Version,InvalidVersion,_=_packaging_symbols()
    combined=SpecifierSet(','.join(str(req.specifier) for req in [*requirements,*constraints] if str(req.specifier)))
    if include_all:
        # PubGrub owns global range propagation. Read the project once, on the
        # first incoming constraint, and admit every target-compatible release
        # that might participate in any subsequently narrowed interval. Never
        # silently discard withdrawn releases: PubGrub tries active ones first.
        universe = _registry_release_candidates(
            name, target, release_cache, allow_yanked=True)
        compatible = [(version, artifact) for version, artifact in universe
                      if _candidate_satisfies(artifact, [], constraints)]
        explicit = set()
        for raw in (preferred_versions or {}).get(_normalized_package_name(name), ()):
            try: explicit.add(Version(raw))
            except InvalidVersion as exc:
                raise RuntimeError('invalid preferred version identity') from exc
        cached = set()
        for raw in _cached_python_versions(pool,name):
            try: cached.add(Version(raw))
            except InvalidVersion: continue
        compatible.sort(key=lambda pair:
                        (not bool(pair[1]['item'].get('yanked')),
                         pair[0] in explicit, pair[0] in cached,
                         not pair[0].is_prerelease, pair[0]), reverse=True)
        return [artifact for _version,artifact in compatible]
    literal_pins=[spec.version for spec in combined if spec.operator=='==' and '*' not in spec.version]
    if literal_pins and not all(combined.contains(Version(pin),prereleases=True) for pin in literal_pins):
        return []
    exact=_exact_registry_pin(requirements,constraints)
    universe=(_registry_exact_release_candidate(name,exact,target,release_cache) if exact is not None
              else _registry_release_candidates(name,target,release_cache))
    candidates=_admitted_pip_versions(pool,universe,combined)
    if not candidates and exact is None:
        # PEP 592 permits a historical yanked release *only if* no compatible
        # active release satisfies these exact constraints and target tags.
        # This is an explicit deterministic resolver policy, not a package-name
        # exception, an unverified replacement dependency or a silent omission.
        withdrawn=[row for row in _registry_release_candidates(name,target,release_cache,allow_yanked=True)
                   if row[1]['item'].get('yanked') is True]
        candidates=_admitted_pip_versions(pool,withdrawn,combined)
        if candidates:
            print('[pool] WARNING: '+name+' has no compatible non-yanked PyPI release '
                  'for this target and active constraints; selecting a withdrawn '
                  'hash-addressed historical artifact (PEP 592)',flush=True)
    if not candidates:return []
    # An earlier installed version is tried first if compatible. If a
    # transitive dependency requires another version, the solver may change it.
    explicit=set()
    for text in (preferred_versions or {}).get(_normalized_package_name(name),()):
        try:explicit.add(Version(text))
        except InvalidVersion as exc:raise RuntimeError('invalid pip preferred version') from exc
    cached=set()
    for text in _cached_python_versions(pool,name):
        try:cached.add(Version(text))
        except InvalidVersion:continue
    reused=[row for row in candidates if row[0] in explicit]
    reused=sorted(reused,key=lambda row:row[0],reverse=True)
    cached_rows=sorted((row for row in candidates if row[0] in cached and row[0] not in explicit),
                       key=lambda row:row[0],reverse=True)
    if reused or cached_rows:
        rest=[row for row in reversed(candidates) if row[0] not in cached and row[0] not in explicit]
        return [row[1] for row in [*reused,*cached_rows,*rest]]
    # Pip prefers the newest compatible release for every non-exact range,
    # including a lone inclusive lower bound.  This is also essential for broad
    # historical requirements such as ``awscli>=...``: walking thousands of
    # releases from the oldest upward creates an avoidable resolver ladder.
    return [row[1] for row in reversed(candidates)]


def _core_metadata_fields(raw, *, expected_name=None, expected_version=None, target=None):
    import email.parser
    if not isinstance(raw,(bytes,bytearray)) or len(raw)>MAX_SOURCE:
        raise RuntimeError('Python core metadata exceeds security limit')
    try:text=bytes(raw).decode('utf-8')
    except UnicodeDecodeError as exc:raise RuntimeError('Python core metadata is not valid UTF-8') from exc
    parsed=email.parser.Parser().parsestr(text,headersonly=True)
    if parsed.defects:raise RuntimeError('malformed Python core metadata headers')
    for field in ('Metadata-Version','Name','Version'):
        if len(parsed.get_all(field) or [])!=1:
            raise RuntimeError('Python core metadata requires a unique '+field)
    if len(parsed.get_all('Requires-Python') or [])>1:
        raise RuntimeError('duplicate Requires-Python metadata')
    metadata_version=parsed.get('Metadata-Version')
    if not re.fullmatch(r'[12]\.\d+',metadata_version or ''):
        raise RuntimeError('unsupported Python core metadata version')
    name=parsed.get('Name');version=parsed.get('Version')
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?',name or ''):
        raise RuntimeError('invalid Python core metadata name identity')
    if not isinstance(name,str) or not name or not isinstance(version,str) or not version:
        raise RuntimeError('Python core metadata lacks package identity')
    _,_,Version,InvalidVersion,_=_packaging_symbols()
    try:parsed_version=Version(version)
    except InvalidVersion as exc:raise RuntimeError('invalid Python core metadata version identity') from exc
    if expected_name is not None and _normalized_package_name(name)!=_normalized_package_name(expected_name):
        raise RuntimeError('Python core metadata name identity differs')
    if expected_version is not None and parsed_version!=Version(expected_version):
        raise RuntimeError('Python core metadata version identity differs')
    requires_python=parsed.get('Requires-Python')
    if target is not None and requires_python and not _requires_python_compatible(requires_python,Version(target.python_full_version)):
        raise RuntimeError('Python core metadata Requires-Python rejects target')
    return name,version,parsed.get_all('Requires-Dist') or [],parsed.get_all('Provides-Extra') or []


@_supervised_operation
def _wheel_core_metadata(path, *, expected_name=None, expected_version=None, target=None):
    import zipfile
    path=Path(path)
    try:
        with zipfile.ZipFile(path) as archive:
            # Wheel Core Metadata lives in a top-level *.dist-info directory.
            # Vendor-bundled packages may contain their own nested *.dist-info
            # directories, which must never be mistaken for the wheel's own.
            names=[member.filename for member in archive.infolist()
                   if member.filename.endswith('.dist-info/METADATA')
                   and member.filename.count('/')==1
                   and '..' not in member.filename.split('/')]
            if len(names)!=1:
                raise RuntimeError('wheel has no unique root dist-info/METADATA: '
                                   +path.name+' ('+str(len(names))+' root entries)')
            info=archive.getinfo(names[0])
            if info.file_size>MAX_SOURCE:raise RuntimeError('wheel metadata exceeds security limit')
            raw=archive.read(names[0])
    except zipfile.BadZipFile as exc:raise RuntimeError('invalid wheel archive') from exc
    _name,_version,requirements,extras=_core_metadata_fields(raw,expected_name=expected_name,
        expected_version=expected_version,target=target)
    directory=names[0].split('/')[0].removesuffix('.dist-info')
    try:directory_name,directory_version,_,_=_parse_wheel_filename(directory+'-py3-none-any.whl')
    except ValueError as exc:raise RuntimeError('invalid wheel dist-info identity') from exc
    Version=_packaging_symbols()[2]
    if _normalized_package_name(directory_name)!=_normalized_package_name(_name) or directory_version!=Version(_version):
        raise RuntimeError('wheel dist-info identity differs from core metadata')
    return requirements,extras


def _pep658_candidate_metadata(candidate, target=None):
    """Return SHA-verified PEP 658 bytes, parsed for the exact target."""
    raw = _verified_pep658_bytes(candidate)
    if raw is None:
        return None
    name, version, requirements, extras = _core_metadata_fields(
        raw, expected_name=candidate['name'], expected_version=candidate['version'],
        target=target)
    _, _, Version, InvalidVersion, _ = _packaging_symbols()
    try:
        same_version = Version(version) == Version(candidate['version'])
    except InvalidVersion:
        same_version = False
    if _normalized_package_name(name) != _normalized_package_name(candidate['name']) or not same_version:
        raise RuntimeError('PyPI core-metadata package identity differs')
    return requirements, extras


def _verified_pep658_bytes(candidate):
    item = candidate['item']
    descriptor = item.get('core-metadata')
    if descriptor is None or descriptor is False:
        return None
    if (not isinstance(descriptor, dict)
            or SHA.fullmatch(str(descriptor.get('sha256', ''))) is None):
        raise RuntimeError('invalid PyPI core-metadata SHA-256')
    _sha, url = _candidate_artifact_identity(candidate)
    digest_sha = descriptor['sha256']

    def load():
        raw = _read_https(url + '.metadata', timeout=90, limit=MAX_SOURCE,
                          user_agent='gpt-trace-dependency-pool/4',
                          expected_host='files.pythonhosted.org')
        if hashlib.sha256(raw).hexdigest() != digest_sha:
            raise RuntimeError('PyPI core metadata SHA-256 mismatch')
        return raw

    # Metadata bytes are artifact-specific, but independent of target Python.
    return _PYPI_CORE_METADATA_CACHE.get_or_compute((url, digest_sha), load)


def _static_sdist_dependency_fields(raw, candidate, target):
    """Only PEP 643 non-dynamic sdist dependency fields are graph-authoritative."""
    import email.parser
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_SOURCE:
        raise RuntimeError('invalid static source core metadata')
    try:
        parsed = email.parser.Parser().parsestr(bytes(raw).decode('utf-8'), headersonly=True)
    except UnicodeError as exc:
        raise RuntimeError('invalid static source core metadata encoding') from exc
    if parsed.defects:
        raise RuntimeError('malformed static source core metadata')
    version = parsed.get('Metadata-Version')
    if not isinstance(version, str) or re.fullmatch(r'2\.\d+', version) is None:
        return None
    if tuple(map(int, version.split('.'))) < (2, 2):
        return None
    dynamic = parsed.get_all('Dynamic', [])
    if any(not isinstance(item, str) for item in dynamic):
        raise RuntimeError('invalid Dynamic source metadata fields')
    if {'requires-dist', 'provides-extra', 'requires-python'} & {
            item.strip().lower() for item in dynamic}:
        return None
    _name, _version, requirements, extras = _core_metadata_fields(
        raw, expected_name=candidate['name'], expected_version=candidate['version'], target=target)
    return (sorted({normalize_legacy_source_requirement(row) for row in requirements}),
            sorted(set(extras)))


def _native_sdist_graph_metadata(pool, candidate, key, target):
    """Prove immutable source graph fields without invoking an unchosen build backend.

    PEP 658 sidecar bytes must match PyPI's published SHA-256. Otherwise the
    complete source archive is SHA-256 checked before examining root PKG-INFO.
    Old/dynamic source metadata is not proof and requires target PEP 517.
    The winning source always undergoes target PEP 517 validation afterwards.
    """
    if candidate['kind'] != 'sdist':
        raise RuntimeError('static source metadata requires sdist identity')
    target = _coerce_target(target)
    sha, url = _candidate_artifact_identity(candidate)
    descriptor = candidate['item'].get('core-metadata')
    if descriptor is not None and descriptor is not False:
        raw = _verified_pep658_bytes(candidate)
    else:
        actual = pool.download(url, 'python-source', key, sha=sha)
        if actual != sha:
            raise RuntimeError('verified source archive identity differs')
        members = _source_archive_files(pool.objects / sha[:2] / sha,
                                        candidate['filename'])
        raw = members.get('PKG-INFO')
    if raw is None:
        return None
    fields = _static_sdist_dependency_fields(raw, candidate, target)
    if fields is None or _source_core_python_gap(raw, target):
        # The real backend supplies the exact build requirements for a targeted
        # compilation witness before the solver may admit this candidate.
        return None
    # Candidate-level target syntax rejection is part of the search protocol,
    # not a materialization failure after Rust has committed to the solution.
    if descriptor is not None and descriptor is not False:
        actual = pool.download(url, 'python-source', key, sha=sha)
        if actual != sha:
            raise RuntimeError('verified source archive identity differs')
    archive = pool.objects / sha[:2] / sha
    interpreter = _native_locked_python(pool, target)
    if interpreter is None:
        raise RuntimeError('source metadata requires a locked target Python')
    _check_legacy_setup_syntax(archive, interpreter, _native_pool_runtime(pool))
    requirements, extras = fields
    return {'kind': 'sdist', 'name': candidate['name'],
            'version': candidate['version'], 'filename': candidate['filename'],
            'sha256': sha, 'url': url, 'requirements': requirements,
            'provides_extra': extras, '_verified_static_sdist': True,
            **_candidate_yank_provenance(candidate)}


def _candidate_artifact_identity(candidate):
    item=candidate['item'];sha=str((item.get('digests') or {}).get('sha256',''));url=item.get('url')
    if not SHA.fullmatch(sha) or not isinstance(url,str):
        raise RuntimeError('candidate artifact lacks immutable identity')
    return sha,url


def _candidate_yank_provenance(candidate):
    """Retain PyPI withdrawal status/reason in every immutable package plan."""
    item=candidate['item']
    if item.get('yanked') is not True:return {}
    reason=item.get('yanked_reason')
    if reason is not None and not isinstance(reason,str):
        raise RuntimeError('invalid PyPI yanked reason metadata')
    return {'yanked':True,'yanked_reason':reason or ''}


def _materialize_candidate_metadata(pool,candidate,key,target,cache):
    """Download one chosen artifact and read its authoritative embedded metadata."""
    identity=(_target_fingerprint(target),candidate['kind'],_normalized_package_name(candidate['name']),
              candidate['version'],candidate['filename'],_candidate_artifact_identity(candidate))
    def materialize():
        sha,url=_candidate_artifact_identity(candidate)
        if candidate['kind']=='wheel':
            actual=pool.download(url,'python',key,sha=sha)
            path=pool.objects/actual[:2]/actual
            requirements,extras=_wheel_core_metadata(path,expected_name=candidate['name'],
                expected_version=candidate['version'],target=target)
            return {'kind':'wheel','name':candidate['name'],'version':candidate['version'],
                    'filename':candidate['filename'],'sha256':actual,'url':url,
                    'requirements':[normalize_legacy_source_requirement(row) for row in requirements],
                    'provides_extra':sorted(set(extras)),
                    **_candidate_yank_provenance(candidate)}
        source=acquire_source_distribution(pool,candidate['name']+'=='+candidate['version'],key,target)
        if source['sha256']!=sha:
            raise RuntimeError('selected source distribution identity changed during resolution')
        return {'kind':'sdist','name':source['name'],'version':source['version'],
                'filename':source['filename'],'sha256':source['sha256'],'url':source['url'],
                'requirements':source['requirements'],'provides_extra':source['provides_extra'],
                **_candidate_yank_provenance(candidate)}
    record=_memo_get_or_compute(cache,identity,materialize)
    artifact=pool.objects/record['sha256'][:2]/record['sha256']
    if artifact.is_symlink() or not artifact.is_file():
        raise RuntimeError('cached resolver metadata lost its content-addressed artifact')
    category='python-source' if record['kind']=='sdist' else 'python'
    pool.reference(record['sha256'],category,key,artifact.stat().st_size)
    return record


def _candidate_probe_identity_from_fingerprint(candidate,fingerprint,no_deps):
    """Preserve the canonical metadata cache identity with a precomputed target hash."""
    return (fingerprint,candidate['kind'],_normalized_package_name(candidate['name']),
            candidate['version'],candidate['filename'],_candidate_artifact_identity(candidate),bool(no_deps))


def _candidate_probe_identity(candidate,target,no_deps):
    """One identity for release metadata and read-only compatibility probes."""
    return _candidate_probe_identity_from_fingerprint(candidate,_target_fingerprint(target),no_deps)


def _candidate_release_metadata(pool,candidate,key,target,probe_cache,artifact_cache,*,
                                no_deps=False,target_fingerprint=None):
    """Use only artifact-specific metadata as evidence for dependency decisions.

    Release JSON may describe another wheel from the same release. It cannot
    prove that this candidate is SAT or UNSAT. A hash-bound sidecar is usable;
    otherwise inspecting the pinned archive is necessary, without installation.
    --no-deps controls graph expansion, never metadata integrity verification.
    """
    target=_coerce_target(target)
    fingerprint=(_target_fingerprint(target) if target_fingerprint is None else target_fingerprint)
    identity=_candidate_probe_identity_from_fingerprint(candidate,fingerprint,no_deps)
    def probe():
        sha,url=_candidate_artifact_identity(candidate)
        core=_pep658_candidate_metadata(candidate,target)
        if core is None:
            return _materialize_candidate_metadata(pool,candidate,key,target,artifact_cache)
        requirements,extras=core
        return {'kind':candidate['kind'],'name':candidate['name'],'version':candidate['version'],
                'filename':candidate['filename'],'sha256':sha,'url':url,
                'requirements':[normalize_legacy_source_requirement(row) for row in requirements],
                'provides_extra':sorted(set(extras)),
                **_candidate_yank_provenance(candidate)}
    return _memo_get_or_compute(probe_cache,identity,probe)


def _locked_pypi_candidate(expected):
    return {'kind': expected['kind'], 'name': expected['name'], 'version': expected['version'],
            'filename': expected['filename'], 'item': {'url': expected['url'],
            'digests': {'sha256': expected['sha256']}, 'yanked': expected.get('yanked', False),
            'yanked_reason': expected.get('yanked_reason')}}


def _verified_pip_source_metadata(pool, candidate, key, target, artifact_cache, source_probe):
    sha, _ = _candidate_artifact_identity(candidate)
    # Solver, recovery and publication observe each source/target pair once.
    identity = ('native-source-artifact', _target_fingerprint(target), sha, candidate['filename'])
    actual = _memo_get_or_compute(artifact_cache, identity,
                                 lambda: source_probe(pool, candidate, key, target))
    size = pool.verify_object(actual['sha256'])
    pool.reference(actual['sha256'], 'python-source', key, size)
    return actual


def _materialize_solution(pool,records,key,target,artifact_cache,executor=None,source_probe=None):
    """Acquire winning artifacts concurrently and verify solve-time metadata exactly."""
    def materialize(expected):
        candidate = _locked_pypi_candidate(expected)
        if expected['kind']=='sdist' and source_probe is not None:
            actual = _verified_pip_source_metadata(pool, candidate, key, target, artifact_cache, source_probe)
        else:
            actual=_materialize_candidate_metadata(pool,candidate,key,target,artifact_cache)
        if expected.get('_verified_static_sdist') is True and (
                expected['kind'] != 'sdist' or source_probe is None
                or not isinstance(actual.get('build_requirements'), list)):
            raise RuntimeError('verified static source lacks mandatory final PEP 517 evidence')
        if (sorted(actual['requirements'])!=sorted(expected['requirements'])
                or sorted(actual['provides_extra'])!=sorted(expected['provides_extra'])
                or (expected['kind']=='sdist' and source_probe is not None
                    and expected.get('_verified_static_sdist') is not True
                    and actual.get('build_requirements')!=expected.get('build_requirements'))
                or _candidate_yank_provenance(candidate)!={
                    key:expected[key] for key in ('yanked','yanked_reason') if key in expected}):
            raise RuntimeError('PyPI release metadata differs from selected artifact metadata: '
                               +expected['name']+'=='+expected['version'])
        return actual
    if executor is None or len(records)<2:
        return [materialize(expected) for expected in records]
    context = contextvars.copy_context()
    futures = []
    try:
        for expected in records:
            futures.append(executor.submit(context.copy().run, materialize, expected))
        return [_shared_future_result(future) for future in futures]
    finally:
        running = (future for future in futures if not future.cancel())
        for _ in _bounded_completed(running):
            pass


def _candidate_satisfies(candidate,requirements,constraints):
    _,_,Version,_,_=_packaging_symbols();version=Version(candidate['version'])
    return all(not req.specifier or req.specifier.contains(version,prereleases=True)
               for req in [*requirements,*constraints])


def _resolve_registry_plan(pool,target,reqs,constraints,key,*,no_deps=False,resolver_cache=None,materialize=True,preferred_versions=None):
    """Mandatory production Rust graph search; no Python search path exists.

    Python retains the exact wheel/PEP-440/PEP-508/PEP-517 evidence oracle.
    Every decision, backjump, state and nogood is owned by the Rust binary.
    """
    bridge = Path(__file__).resolve().with_name('verified_resolver_bridge.py')
    if bridge.is_symlink() or not bridge.is_file():
        raise RuntimeError('missing sealed native Rust solver bridge')
    spec = importlib.util.spec_from_file_location('verified_resolver_bridge', bridge)
    if spec is None or spec.loader is None:
        raise RuntimeError('cannot load mandatory native resolver bridge')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    host = {
        '_IncompatibleSourceCandidate': _IncompatibleSourceCandidate,
        '_POOL_PROGRESS': _POOL_PROGRESS,
        '_SingleFlightCache': _SingleFlightCache,
        '__file__': __file__,
        '_candidate_artifact_identity': _candidate_artifact_identity,
        '_candidate_probe_identity_from_fingerprint': _candidate_probe_identity_from_fingerprint,
        '_candidate_release_metadata': _candidate_release_metadata,
        '_candidate_satisfies': _candidate_satisfies,
        '_candidate_versions': _candidate_versions,
        '_canonical_pip_preferences': _canonical_pip_preferences,
        '_coerce_target': _coerce_target,
        '_constraint_map': _constraint_map,
        '_marker_active': _marker_active,
        '_materialize_solution': _materialize_solution,
        '_memo_get_or_compute': _memo_get_or_compute,
        '_native_sdist_graph_metadata': _native_sdist_graph_metadata,
        '_normalized_package_name': _normalized_package_name,
        '_packaging_symbols': _packaging_symbols,
        '_parse_registry_requirement': _parse_registry_requirement,
        '_registered_operation': _registered_operation,
        '_shared_future_result': _shared_future_result,
        '_target_fingerprint': _target_fingerprint,
    }
    return module.solve(host,pool,target,reqs,constraints,key,no_deps=no_deps,
                        resolver_cache=resolver_cache,materialize=materialize,
                        preferred_versions=preferred_versions)


def _pip_plan_path(stage, key):
    if not isinstance(key, str) or re.fullmatch(r'[A-Za-z0-9_-]+', key) is None:
        raise ValueError('unsafe pip plan identity')
    return Path(stage)/'metadata'/('pip-plan-'+key+'.json')


def _read_pip_plan_tree(stage, key, *, native_inputs=None, migrate=False):
    """Verify the graph of immutable completion records, not only its root."""
    records = {}
    active = set()
    def visit(identity, expected_sha=None, expected_target=None):
        if identity in active:
            raise ValueError('cyclic pip build closure')
        path = _pip_plan_path(stage, identity)
        if path.is_symlink() or not path.is_file():
            raise ValueError('missing or unsafe pip build checkpoint: '+identity)
        raw = path.read_bytes()
        if expected_sha is not None and hashlib.sha256(raw).hexdigest() != expected_sha:
            raise ValueError('pip build checkpoint integrity differs: '+identity)
        plan = json.loads(raw)
        if (plan.get('artifact_model') != PIP_ARTIFACT_MODEL or
                plan.get('plan_schema') != PIP_PLAN_SCHEMA or plan.get('optional_failed')):
            raise ValueError('incomplete or incompatible pip build checkpoint')
        stable_key = _plan_group_key(plan)
        historical = None
        if migrate and identity != stable_key:
            runtime = plan['resolver_policy']['runtime']
            if identity != _plan_group_key(plan, runtime):
                raise ValueError('retained Pip plan does not match its resolution inputs')
            historical = runtime
        _pip_plan_artifact_shas(plan, native_inputs=native_inputs, migrate=migrate, legacy_runtime=historical)
        if expected_target is not None and (plan['target'] != expected_target
                                            or identity != stable_key and historical is None):
            raise ValueError('pip build dependency input identity differs')
        children = plan.get('build_plans', {})
        if not isinstance(children, dict) or any(not isinstance(sha, str) or not SHA.fullmatch(sha)
                                                  for sha in children.values()):
            raise ValueError('invalid pip build checkpoint references')
        if identity in records:
            return
        active.add(identity)
        for child, sha in sorted(children.items()):
            visit(child, sha, plan['target'])
        active.remove(identity)
        records[identity] = plan
    visit(key)
    return records


def reuse_pip_plan(pool,target,reqs,key,*,constraints=(),no_deps=False,preferred_versions=None):
    """Reuse a verified completed logical plan without network or resolver work."""
    target=_coerce_target(target)
    path=pool.stage/'metadata'/('pip-plan-'+key+'.json')
    if not path.is_file() or path.is_symlink():return False
    try:
        plan=json.loads(path.read_bytes())
        if (plan.get('artifact_model')!=PIP_ARTIFACT_MODEL or plan.get('plan_schema')!=PIP_PLAN_SCHEMA
                or plan.get('target')!=target.as_dict() or plan.get('requested')!=sorted(set(reqs))
                or plan.get('constraints')!=sorted(set(constraints))
                or plan.get('preferred_versions',{})!=_canonical_pip_preferences(preferred_versions)
                or plan.get('no_deps') is not bool(no_deps)):
            return False
        plans = _read_pip_plan_tree(pool.stage, key, native_inputs=getattr(pool, 'native_inputs', None))
        for dependency, completed in plans.items():
            for row in completed['packages']:
                sha = row['sha256']
                size = pool.verify_object(sha)
                category='python-source' if row['kind']=='sdist' else 'python'
                pool.reference(sha,category,dependency,size)
    except (OSError,ValueError,TypeError,KeyError,json.JSONDecodeError) as exc:
        raise RuntimeError('invalid retained pip checkpoint: '+str(exc)) from exc
    if _POOL_PROGRESS is None: print('[pool] reused verified pip closure '+key,flush=True)
    return True


def _pip_plan_fields(target, reqs, packages, *, constraints, no_deps, build_plans, preferred_versions,
                     native_inputs, optional_failed=None, resolver_runtime=None):
    target = _coerce_target(target)
    files=[{'filename':row['filename'],'sha256':row['sha256']} for row in packages if row['kind']=='wheel']
    sources=[{key_:row[key_] for key_ in ('name','version','filename','url','sha256','requirements','provides_extra')}
             for row in packages if row['kind']=='sdist']
    plan={'artifact_model':PIP_ARTIFACT_MODEL,'plan_schema':PIP_PLAN_SCHEMA,
          'resolver_policy':{'schema':PIP_PLAN_SCHEMA,'name':PIP_RESOLVER_POLICY,'target_fingerprint':_target_fingerprint(target),
                             'runtime':_pip_runtime(packages, native_inputs, target, resolver_runtime=resolver_runtime)},
          'target':target.as_dict(),'python':target.python_full_version,
          'requested':sorted(set(reqs)),'constraints':sorted(set(constraints)),
          'preferred_versions':_canonical_pip_preferences(preferred_versions),
          'no_deps':bool(no_deps),'packages':packages,'files':files,'source_archives':sources,
          'build_plans':dict(sorted((build_plans or {}).items()))}
    if optional_failed is not None:
        if packages or build_plans:
            raise RuntimeError('optional Pip failure has artifacts')
        plan['optional_failed'] = optional_failed
        plan.pop('resolver_policy')
        plan.pop('build_plans')
    return plan


def _pip_plan_data(target, reqs, packages, *, constraints, no_deps, build_plans, preferred_versions,
                   native_inputs, optional_failed=None, resolver_runtime=None):
    plan = _pip_plan_fields(target, reqs, packages, constraints=constraints, no_deps=no_deps,
                            build_plans=build_plans, preferred_versions=preferred_versions,
                            native_inputs=native_inputs, optional_failed=optional_failed,
                            resolver_runtime=resolver_runtime)
    if optional_failed is None:
        try:_pip_plan_artifact_shas(plan, native_inputs=native_inputs, resolver_runtime=resolver_runtime)
        except (ValueError,KeyError,TypeError) as exc:raise RuntimeError('invalid pip closure: '+str(exc)) from exc
    return plan


def _write_pip_plan(pool,target,reqs,key,packages,*,constraints=(),no_deps=False,build_plans=None,preferred_versions=None):
    stage = pool.stage
    native_inputs = getattr(pool, 'native_inputs', None)
    plan = _pip_plan_data(target, reqs, packages, constraints=constraints, no_deps=no_deps,
                          build_plans=build_plans, preferred_versions=preferred_versions,
                          native_inputs=native_inputs)
    for child, expected_sha in plan['build_plans'].items():
        _read_pip_plan_tree(stage, child, native_inputs=native_inputs)
        if digest(_pip_plan_path(stage, child)) != expected_sha:
            raise RuntimeError('build checkpoint changed before parent publication')
    # A completed checkpoint is durable only after its CAS links and metadata
    # directory entries have been synchronized, not merely their file contents.
    for row in packages:
        sha = row['sha256']
        pool.verify_object(sha)
        with (pool.objects/sha[:2]/sha).open('rb') as artifact:
            os.fsync(artifact.fileno())
    for directory in sorted({(pool.objects/row['sha256'][:2]) for row in packages}):
        _sync_directory(directory)
    _sync_directory(pool.objects)
    # Serialize publication with preference lookups. Readers must not see a
    # partially published plan, and the index must not miss a new checkpoint.
    with pool._cached_version_lock:
        metadata = stage / 'metadata'
        previous = _cached_version_directory_identity(metadata)
        path = metadata / ('pip-plan-' + key + '.json')
        write_new(path, json.dumps(plan, sort_keys=True, separators=(',', ':')))
        fd = os.open(metadata, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        index = getattr(pool, '_cached_python_version_index', None)
        if index is not None and index['directories'].get('plans') == previous:
            _cached_version_replace(index, 'plans', path,
                                    _cached_version_file_identity(path),
                                    _cached_version_plan_rows(pool, plan))
            index['directories']['plans'] = _cached_version_directory_identity(metadata)
        # If unrelated files changed the directory first, leave the old
        # signature intact: the next lookup discovers every new entry.



def pip_closure(pool,target,reqs,key,*,constraints=(),no_deps=False,resolver_cache=None):
    if not reqs:return
    target=_coerce_target(target);stage=pool.stage
    write_new(stage/'metadata'/('pip-'+key+'.txt'),'\n'.join(sorted(set(reqs)))+'\n')
    packages=_resolve_registry_plan(pool,target,reqs,constraints,key,no_deps=no_deps,
                                    resolver_cache=resolver_cache)
    _write_pip_plan(pool,target,reqs,key,packages,constraints=constraints,no_deps=no_deps)


def _historical_exact_pip_pins(requirements, target):
    """Extract exact active direct installs; no PyPI version substitution.

    Pins from preceding successful, required recipe commands are part of the
    task-local installed environment, even if the next requirements file names
    the same distribution without a version.  Keep this per task and target.
    """
    Requirement, _SpecifierSet, _Version, _InvalidVersion, _env = _packaging_symbols()
    markers = _target_marker_environment(target)
    result = {}
    for raw in sorted(set(requirements)):
        requirement = Requirement(normalize_legacy_source_requirement(raw))
        if requirement.url is not None:
            continue
        if requirement.marker is not None and not requirement.marker.evaluate(markers):
            continue
        specifications = tuple(requirement.specifier)
        if (len(specifications) != 1 or specifications[0].operator != '=='
                or '*' in specifications[0].version):
            continue
        name = _normalized_package_name(requirement.name)
        exact = requirement.name + '==' + specifications[0].version
        if name in result and result[name] != exact:
            raise RuntimeError('conflicting exact pins within a pip recipe step: ' + name)
        result[name] = exact
    return result


def _historical_pip_preferences(prior, requirements, constraints, target, *, upgrade=False):
    """Prefer earlier successful installs without forbidding needed changes.

    A previous exact installation does not constrain the next Pip transaction.
    Preserve its version as a verified, task-specific ordering preference.
    Explicit subsequent requirements and constraints always take precedence.
    """
    Requirement, _SpecifierSet, Version, InvalidVersion, _env = _packaging_symbols()
    current_pins = _historical_exact_pip_pins(requirements, target)
    requested = {}
    for raw in sorted(set(requirements)):
        requirement = Requirement(normalize_legacy_source_requirement(raw))
        if requirement.marker is not None and not requirement.marker.evaluate(_target_marker_environment(target)):
            continue
        requested[_normalized_package_name(requirement.name)] = requirement
    explicit_constraints = {}
    for raw in sorted(set(constraints)):
        requirement = Requirement(normalize_legacy_source_requirement(raw))
        if requirement.marker is not None and not requirement.marker.evaluate(_target_marker_environment(target)):
            continue
        explicit_constraints.setdefault(_normalized_package_name(requirement.name), []).append(requirement)
    inherited = {}
    for name, original in sorted(prior.items()):
        if name in current_pins:
            continue
        if upgrade and name in requested:
            continue
        installed = Requirement(original)
        try:
            version = Version(next(iter(installed.specifier)).version)
        except (InvalidVersion, ValueError, StopIteration) as exc:
            raise RuntimeError('invalid retained pip recipe pin') from exc
        if (name in requested and requested[name].specifier
                and not requested[name].specifier.contains(version, prereleases=True)):
            continue
        if any(req.specifier and not req.specifier.contains(version, prereleases=True)
               for req in explicit_constraints.get(name, ())):
            continue
        inherited[name] = original
    return inherited


def acquire_pip_group(pool,key,group,*,resolver_cache=None,phase=None,selection=None,preferences_override=None):
    """Deduplicate concurrent build/runtime closures by exact plan identity."""
    with _bounded_lock(pool._state_lock):
        locks=getattr(pool,'_native_group_locks',None)
        if locks is None:
            locks={};pool._native_group_locks=locks
        lock=locks.setdefault(key,_OwnedLock())
        if not hasattr(pool, '_native_group_context'):
            pool._native_group_context = threading.local()
            pool._native_group_edges = defaultdict(set)
        stack = getattr(pool._native_group_context, 'stack', ())
        if key in stack:
            raise RuntimeError('cyclic native pip build requirements')
        if stack:
            parent = stack[-1]
            pending = [key]; seen = set()
            while pending:
                current = pending.pop()
                if current == parent:
                    raise RuntimeError('cyclic concurrent pip build requirements')
                if current not in seen:
                    seen.add(current)
                    pending.extend(pool._native_group_edges[current])
            pool._native_group_edges[parent].add(key)
    try:
        with lock:
            pool._native_group_context.stack = (*stack, key)
            try:
                return _native_pip_group_locked(pool,key,group,phase=phase,selection=selection,
                                                preferences_override=preferences_override)
            finally:
                pool._native_group_context.stack = stack
    finally:
        if stack:
            with _bounded_lock(pool._state_lock):
                pool._native_group_edges[stack[-1]].discard(key)


def _refresh_dynamic_pip_metadata(pool, target, key, packages):
    """Keep the admissible graph when its native source dependency fields still match."""
    cache = _native_solver_cache(pool)
    refreshed = []
    for row in packages:
        if row['kind'] != 'sdist' or row.get('_verified_static_sdist') is True:
            refreshed.append(row)
            continue
        try:
            actual = _verified_pip_source_metadata(pool, _locked_pypi_candidate(row), key, target,
                                                   cache['artifact_metadata'], cache['native_source_probe'])
        except _IncompatibleSourceCandidate:
            return None
        if any(sorted(actual[field]) != sorted(row[field]) for field in ('requirements', 'provides_extra')):
            return None
        refreshed.append({**row, 'build_requirements': actual['build_requirements']})
    return refreshed


def _explore_pip_selection(pool, target, key, group, preferences):
    """Checkpoint a solved graph before unrelated closures can suspend the batch."""
    inputs = [key, group['target'], group['requirements'], group['constraints'], group['no_deps'], preferences]
    identity, relative, saved = _solution_checkpoint(pool, inputs)
    native_inputs = getattr(pool, 'native_inputs', None)
    if saved is not None:
        if saved['identity'] != identity:
            raise RuntimeError('retained Pip solution identity differs')
        packages = saved['packages']
        graph_inputs = _pip_graph_inputs(packages, native_inputs)
        os_field = 'target_metadata_os_sha256'
        runtime = _pip_runtime(packages, graph_inputs, target)
        recorded = saved['runtime']
        if recorded != runtime and os_field in recorded and recorded == {**runtime, os_field: recorded[os_field]}:
            packages = _refresh_dynamic_pip_metadata(pool, target, key, packages)
        elif recorded != runtime:
            packages = None
        if packages is not None:
            _validate_pip_plan_graph({'target': group['target'], 'requested': group['requirements'],
                'constraints': group['constraints'], 'no_deps': group['no_deps'], 'packages': packages,
                'resolver_policy': {'schema': PIP_PLAN_SCHEMA, 'name': PIP_RESOLVER_POLICY,
                    'target_fingerprint': _target_fingerprint(target), 'runtime': runtime}},
                native_inputs=graph_inputs)
            if not (pool.stage / relative).is_file():
                write_new(pool.stage / relative, json.dumps({'identity': identity, 'packages': packages,
                          'runtime': runtime}, sort_keys=True))
            return packages
    packages = _native_resolve_registry(pool, target, group['requirements'], group['constraints'], key,
                                        no_deps=group['no_deps'], preferred_versions=preferences, materialize=False)
    if getattr(pool, 'operation_id', None) is not None:
        graph_inputs = _pip_graph_inputs(packages, native_inputs)
        write_new(pool.stage / relative, json.dumps({'identity': identity, 'packages': packages,
                  'runtime': _pip_runtime(packages, graph_inputs, target)}, sort_keys=True))
    return packages


def _native_pip_group_locked(pool,key,group,*,phase=None,selection=None,preferences_override=None):
    """Resolve metadata separately from publication; preserve single-group behavior."""
    if phase not in (None, 'plan', 'sources', 'compile', 'publish'):
        raise ValueError('invalid native pip acquisition phase')
    if phase in ('sources', 'compile', 'publish') and not isinstance(selection, dict):
        raise RuntimeError('native pip preparation requires a verified planned result')
    target=_coerce_target(group['target'])
    if phase == 'sources':
        return _global_pip_finish_sources(pool, key, group, selection, _native_solver_cache(pool))
    if phase == 'compile':
        observations = {}
        required_native = set()
        rejected = {}
        for record in selection['packages']:
            try:
                diagnostic = _prove_pip_source_compilation(pool, target, record)
                if diagnostic is not None:
                    rejected[record['sha256']] = diagnostic
            except _native_guest_module().NativeGuestRequired as demand:
                _persist_native_observation(pool, 'pip:compile:' + key + ':' + record['sha256'], demand, observations, required_native)
        if observations:
            raise _native_guest_module().NativeGuestRequired(observations, optional=observations.keys() - required_native)
        return rejected
    path = _pip_plan_path(pool.stage, key)
    if preferences_override is None and path.exists():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('unsafe native pip checkpoint')
        previous = json.loads(path.read_bytes())
        if previous.get('optional_failed'):
            if (previous.get('target') != target.as_dict() or
                    previous.get('requested') != sorted(set(group['requirements'])) or
                    previous.get('constraints') != sorted(set(group['constraints'])) or
                    previous.get('preferred_versions',{}) != _canonical_pip_preferences(group.get('preferred_versions')) or
                    previous.get('no_deps') is not group['no_deps']):
                raise RuntimeError('optional pip outcome identity differs')
            if group['required']:
                raise RuntimeError('required pip closure has only a recorded optional failure: '+key)
            return ({'status':'optional-failed', 'error':previous['optional_failed']}
                    if phase in ('plan', 'sources') else 'optional-failed')
    if preferences_override is None and reuse_pip_plan(pool,target,group['requirements'],key,
                      constraints=group['constraints'],no_deps=group['no_deps'],
                      preferred_versions=group.get('preferred_versions')):
        if phase in ('plan', 'sources'):
            return {'status':'reused', 'packages':json.loads(path.read_bytes())['packages']}
        return 'reused'
    if phase == 'publish' and selection['status'] == 'optional-failed':
        if group['required']:
            raise RuntimeError('required native pip closure cannot publish optional failure')
        write_new(pool.stage/'metadata'/('pip-plan-'+key+'.json'),json.dumps({
            'artifact_model':PIP_ARTIFACT_MODEL,'plan_schema':PIP_PLAN_SCHEMA,
            'target':target.as_dict(),'python':target.python_full_version,
            'requested':sorted(set(group['requirements'])),'constraints':sorted(set(group['constraints'])),
            'preferred_versions':_canonical_pip_preferences(group.get('preferred_versions')),
            'no_deps':group['no_deps'],'optional_failed':selection['error'],
            'packages':[],'files':[],'source_archives':[]},sort_keys=True))
        return 'optional-failed'
    try:
        if phase == 'publish':
            if selection['status'] != 'planned':
                raise RuntimeError('invalid native pip publication selection')
            cache = _native_solver_cache(pool)
            packages = _materialize_solution(
                pool, selection['packages'], key, target,
                cache['artifact_metadata'], executor=cache.get('metadata_executor'),
                source_probe=cache['native_source_probe'])
        else:
            preferences = preferences_override if preferences_override is not None else group.get('preferred_versions')
            if phase == 'plan':
                packages = _explore_pip_selection(pool, target, key, group, preferences)
                return {'status': 'planned', 'packages': packages}
            packages = _native_resolve_registry(
                pool, target, group['requirements'], group['constraints'], key,
                no_deps=group['no_deps'], preferred_versions=preferences, materialize=True)
        build_plans = _native_acquire_build_dependencies(pool,target,packages)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        detail = str(exc)
        if isinstance(exc, subprocess.TimeoutExpired) and exc.output:
            detail += '; last pip output: ' + exc.output[-5000:].decode(errors='replace')
        if group['required']:
            evidence={
                'closure':key,
                'requirements':sorted(set(group['requirements'])),
                'constraints':sorted(set(group['constraints'])),
                'preferred_versions':_canonical_pip_preferences(group.get('preferred_versions')),
                'no_deps':group['no_deps'],
                'tasks':sorted(set(group['tasks'])),
                'target':target.as_dict(),
            }
            print('[pool] required pip closure input evidence: '
                  +json.dumps(evidence,sort_keys=True,ensure_ascii=False),
                  file=sys.stderr,flush=True)
            raise RuntimeError('required native pip closure '+key+' failed: '+detail) from exc
        if phase == 'plan':
            return {'status':'optional-failed', 'error':str(exc)}
        write_new(pool.stage/'metadata'/('pip-plan-'+key+'.json'),json.dumps({
            'artifact_model':PIP_ARTIFACT_MODEL,'plan_schema':PIP_PLAN_SCHEMA,
            'target':target.as_dict(),'python':target.python_full_version,
            'requested':sorted(set(group['requirements'])),'constraints':sorted(set(group['constraints'])),
            'preferred_versions':_canonical_pip_preferences(group.get('preferred_versions')),
            'no_deps':group['no_deps'],'optional_failed':str(exc),
            'packages':[],'files':[],'source_archives':[]},sort_keys=True))
        return 'optional-failed'
    _write_pip_plan(pool,target,group['requirements'],key,packages,
                    constraints=group['constraints'],no_deps=group['no_deps'],build_plans=build_plans,
                    preferred_versions=group.get('preferred_versions'))
    return 'acquired'



def _global_pip_policy():
    """An explicit versioned ceiling on additional verified Rust graph solves."""
    source = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if source.is_symlink() or not source.is_file():
        raise RuntimeError('missing sealed global Pip planning policy')
    with source.open('rb') as stream:
        policy = tomllib.load(stream)['acquisition']
    count = policy.get('pip_global_plan_variants')
    if type(count) is not int or count < 1:
        raise RuntimeError('invalid global Pip solution variant budget')
    return count


def _global_pip_artifacts(selection):
    """A distinct PyPI SHA-256 is downloaded no more than once across closures."""
    if selection['status'] == 'optional-failed':
        return frozenset()
    if selection['status'] not in ('planned', 'reused'):
        raise RuntimeError('invalid global Pip selection')
    return frozenset(row['sha256'] for row in selection['packages'])


def _pip_trial_preferences(key, group, planned, variant):
    """Enumerate preferences from versions actually seen by verified trial solves."""
    from collections import Counter

    own = planned[key]
    if own['status'] not in ('planned', 'reused'):
        return None
    Version = _packaging_symbols()[2]
    own_versions = {_normalized_package_name(row['name']): Version(row['version']) for row in own['packages']}
    observed = defaultdict(Counter)
    for other, result in planned.items():
        if other == key:
            continue
        for row in result.get('packages', ()):
            name = _normalized_package_name(row['name'])
            if name in own_versions:
                version = Version(row['version'])
                if version != own_versions[name]:
                    observed[name][version] += 1
    if not observed:
        return None
    preferences = _canonical_pip_preferences(group.get('preferred_versions'))
    for name, versions in sorted(observed.items()):
        ordered = sorted(versions, key=lambda version: (-versions[version], version))
        if variant <= len(ordered):
            # The resolver ranks preferred membership, so nominate one release.
            preferences[name] = [str(ordered[variant - 1])]
    if variant > max(map(len, observed.values())):
        return None
    return preferences


def _global_pip_finish_sources(pool, key, group, choice, cache):
    """Get authoritative build requirements only for selected source archives.

    PEP 517 metadata is inherently unavailable without executing the isolated
    backend for some sdists. Those winning archives must be acquired in the
    metadata phase, not guessed from PKG-INFO.
    """
    if choice['status'] != 'planned':
        return choice
    sources = [row for row in choice['packages'] if row['kind'] == 'sdist']
    if not sources:
        return choice
    target = _coerce_target(group['target'])
    observed = _materialize_solution(
        pool, sources, key, target, cache['artifact_metadata'],
        executor=cache.get('metadata_executor'), source_probe=cache['native_source_probe'])
    by_identity = {(row['name'], row['version'], row['sha256']):row for row in observed}
    rows = [by_identity[(row['name'], row['version'], row['sha256'])]
            if row['kind'] == 'sdist' else row for row in choice['packages']]
    return {'status':'planned', 'packages':rows}


def _global_pip_child_groups(key, group, choice, *, resolver_runtime=None):
    """Discover the recursively required PEP 517 build graphs before publish."""
    if choice['status'] == 'optional-failed':
        return {}
    requirements = set()
    for row in choice['packages']:
        if row['kind'] != 'sdist':
            continue
        builds = row.get('build_requirements')
        if not isinstance(builds, list):
            raise RuntimeError('verified source has no observed PEP 517 build requirements')
        for rows in builds:
            if not isinstance(rows, list) or not all(isinstance(x, str) for x in rows):
                raise RuntimeError('invalid verified PEP 517 build requirements')
            if rows:
                requirements.add(tuple(sorted(set(rows))))
    if not requirements:
        return {}
    target = _coerce_target(group['target'])
    result = {}
    for rows in sorted(requirements):
        child = _pip_group_key(target, rows, (), False, None,
                               _resolver_runtime_identity() if resolver_runtime is None else resolver_runtime)
        result[child] = {'target':target.as_dict(), 'requirements':list(rows),
                         'constraints':[], 'preferred_versions':{},
                         'no_deps':False, 'required':True, 'tasks':[],
                         'steps':['observed PEP 517 build environment']}
    return result


def _global_pip_levels(groups, edges):
    """Acyclic child-before-parent publication layers."""
    depth = {}
    active = set()
    def visit(key):
        if key in active:
            raise RuntimeError('cyclic verified PEP 517 build requirements')
        if key in depth:
            return depth[key]
        active.add(key)
        children = edges.get(key, set())
        if not children.issubset(groups):
            raise RuntimeError('missing planned PEP 517 build closure')
        value = 1 + max((visit(child) for child in children), default=-1)
        active.remove(key)
        depth[key] = value
        return value
    for key in sorted(groups):
        visit(key)
    layers = defaultdict(list)
    for key in sorted(depth):
        layers[depth[key]].append(key)
    return [layers[level] for level in sorted(layers)]


def _record_pip_archive(artifacts, package):
    sha, url = package['sha256'], package['url']
    if not SHA.fullmatch(sha):
        raise RuntimeError('invalid planned Pip artifact identity')
    _validate_https_endpoint(url, 'files.pythonhosted.org')
    size = package.get('download_size')
    if size is not None and (type(size) is not int or size < 0):
        raise RuntimeError('invalid planned Pip archive size')
    row = artifacts.setdefault(sha, {'filename': package['filename'], 'size': size, 'urls': set()})
    if size is not None:
        if row['size'] is not None and row['size'] != size:
            raise RuntimeError('conflicting planned Pip archive sizes')
        row['size'] = size
    row['urls'].add(url)
    return row


def _pip_materialization_manifest(pool, groups, planned, edges):
    """One size and one progress identity per selected immutable archive."""
    artifacts = {}
    tasks = {key: set(group['tasks']) for key, group in groups.items()}
    for layer in reversed(_global_pip_levels(groups, edges)):
        for key in layer:
            for child in edges.get(key, ()):
                tasks[child].update(tasks[key])
    for key, choice in sorted(planned.items()):
        for package in choice.get('packages', ()):
            row = _record_pip_archive(artifacts, package)
            row.setdefault('closures', set()).add(key)
            row.setdefault('tasks', set()).update(tasks[key])
    for sha, row in artifacts.items():
        path = pool.objects / sha[:2] / sha
        row['cached'] = pool.available(sha)
        if path.is_symlink():
            raise RuntimeError('unsafe planned Pip object')
        if row['cached']:
            size = pool.verify_object(sha)
            if row['size'] is not None and row['size'] != size:
                raise RuntimeError('cached Pip archive size differs from plan')
            row['size'] = size
        row['retained_bytes'] = 0
        for field in ('urls', 'closures', 'tasks'):
            row[field] = sorted(row[field])
        if row['cached'] or row['size'] is None or len(row['urls']) != 1:
            continue
        name = hashlib.sha256(row['urls'][0].encode()).hexdigest()
        raw = pool.stage / 'downloads' / name
        retained = getattr(pool, 'resume_from', None)
        if not raw.exists() and retained is not None:
            previous = retained / 'downloads' / name
            if previous.is_symlink():
                raise RuntimeError('unsafe retained Pip archive')
            if previous.is_file() and 0 < previous.stat().st_size <= row['size']:
                with _registered_operation('restore interrupted Pip transfer'):
                    raw.parent.mkdir(exist_ok=True)
                    shutil.copyfile(previous, raw)
                    if raw.stat().st_size != previous.stat().st_size:
                        raise RuntimeError('retained Pip transfer changed')
        if raw.is_symlink():
            raise RuntimeError('unsafe partial Pip archive')
        if raw.is_file():
            size = raw.stat().st_size
            if size > row['size']:
                raise RuntimeError('retained Pip transfer exceeds planned size')
            if size == row['size']:
                if digest(raw) != sha:
                    raise RuntimeError('complete retained Pip transfer has invalid digest')
                pool.put(raw, 'python', sorted(row['closures'])[0], verified_sha=sha)
                row['cached'] = True
            else:
                row['retained_bytes'] = size
    return artifacts


def _pip_plan_checkpoint(pool, initial):
    identity = hashlib.sha256(json.dumps(initial, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return pool.stage / 'metadata' / ('pip-materialization-' + identity + '.json')


def _read_global_pip_checkpoint(pool, initial, checkpoint):
    retained = getattr(pool, 'resume_from', None)
    if retained is None:
        return None
    path = retained / 'metadata' / checkpoint.name
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('unsafe retained Pip materialization plan')
    record = json.loads(path.read_bytes())
    if record['operation_id'] != pool.operation_id:
        return None
    if record.get('schema') != 4:
        return None
    if record['initial'] != initial:
        raise RuntimeError('retained Pip materialization plan identity differs')
    planned = record['planned']
    native_inputs = getattr(pool, 'native_inputs', None)
    groups = dict(initial)
    edges = {}
    frontier = set(initial)
    while frontier:
        key = min(frontier)
        frontier.remove(key)
        group = groups[key]
        choice = planned[key]
        status = choice['status']
        target = _coerce_target(group['target'])
        if ((status == 'optional-failed' or any(row['kind'] == 'sdist' for row in choice['packages']))
                and _target_native_inputs(record['native_inputs'], target) != _target_native_inputs(native_inputs, target)):
            return None
        if status == 'optional-failed':
            if group['required'] or not isinstance(choice['error'], str):
                raise RuntimeError('invalid retained optional Pip result')
        else:
            if status not in ('planned', 'reused'):
                raise RuntimeError('invalid retained Pip result')
            completed_path = _pip_plan_path(pool.stage, key)
            if status == 'reused' or completed_path.is_file():
                if not reuse_pip_plan(pool, target, group['requirements'], key,
                        constraints=group['constraints'], no_deps=group['no_deps'],
                        preferred_versions=group.get('preferred_versions')):
                    raise RuntimeError('retained completed Pip closure is unavailable')
                completed = json.loads(completed_path.read_bytes())
                if set(_pip_plan_artifact_shas(completed, native_inputs=getattr(pool, 'native_inputs', None))) != _global_pip_artifacts(choice):
                    raise RuntimeError('retained completed Pip closure differs from selection')
            _validate_pip_plan_graph({'target': group['target'], 'requested': group['requirements'],
                'constraints': group['constraints'], 'no_deps': group['no_deps'], 'packages': choice['packages'],
                'resolver_policy': {'schema': PIP_PLAN_SCHEMA, 'name': PIP_RESOLVER_POLICY,
                    'target_fingerprint': _target_fingerprint(target),
                    'runtime': _pip_runtime(choice['packages'], native_inputs, target)}}, native_inputs=native_inputs)
        children = _global_pip_child_groups(key, group, choice)
        edges[key] = set(children)
        for child, info in children.items():
            if child not in groups:
                groups[child] = info
                frontier.add(child)
            elif any(groups[child].get(field) != info.get(field) for field in
                     ('target', 'requirements', 'constraints', 'no_deps', 'required')):
                raise RuntimeError('retained Pip build group identity differs')
    if set(planned) != set(groups):
        raise RuntimeError('retained Pip plan coverage differs')
    _global_pip_levels(groups, edges)
    return planned, groups, edges


def _publish_pip_materialization_plan(pool, initial, planned, groups, edges, checkpoint, *, deferred=()):
    if getattr(pool, 'operation_id', None) is not None:
        write_new(checkpoint, json.dumps({'schema': 4, 'operation_id': pool.operation_id,
                   'native_inputs': getattr(pool, 'native_inputs', None), 'initial': initial, 'planned': planned}, sort_keys=True, separators=(',', ':')))
    artifacts = _pip_materialization_manifest(pool, groups, {key: choice for key, choice in planned.items()
                                                              if key not in deferred}, edges)
    unknown = [sha for sha, row in artifacts.items() if row['size'] is None]
    if unknown:
        write_new(checkpoint.with_name(checkpoint.stem + '-volume.json'),
                  json.dumps({'unknown_size_sha256': unknown, 'artifacts': artifacts}, sort_keys=True))
        raise RuntimeError('Pip materialization size unavailable for: ' + ', '.join(unknown))
    total = sum(row['size'] for row in artifacts.values())
    cached = sum(row['size'] for row in artifacts.values() if row['cached'])
    retained = sum(row['retained_bytes'] for row in artifacts.values())
    remaining = total - cached - retained
    report = {'unique_archives': len(artifacts), 'total_bytes': total, 'cached_bytes': cached,
              'retained_bytes': retained, 'remaining_bytes': remaining, 'artifacts': artifacts}
    write_new(checkpoint.with_name(checkpoint.stem + '-volume.json'),
              json.dumps(report, sort_keys=True, separators=(',', ':')))
    print('[pool] Pip materialization plan: %d archives | %.3f GiB total | %.3f GiB cached | '
          '%.3f GiB partial | %.3f GiB remaining' % (len(artifacts), total / 1024**3,
              cached / 1024**3, retained / 1024**3, remaining / 1024**3), flush=True)
    for row in sorted(artifacts.values(), key=lambda item: item['size'], reverse=True)[:20]:
        print('[pool] Pip artifact: %.1f MiB %s | %s' % (row['size'] / 1048576,
              row['filename'], ', '.join(row['tasks'])), flush=True)
    if _POOL_PROGRESS is not None:
        _POOL_PROGRESS.begin_artifact_phase('Pip materialization', artifacts)
    if getattr(pool, 'download_budget', None) is not None:
        pool.download_budget(remaining)
    return report


def _pip_build_groups(key, groups, choice, frontier):
    children = _global_pip_child_groups(key, groups[key], choice)
    for child, info in children.items():
        if child == key:
            raise RuntimeError('self-referential PEP 517 build requirements')
        if child not in groups:
            groups[child] = frontier[child] = info
            continue
        if any(groups[child][field] != info[field] for field in ('target', 'requirements', 'constraints', 'no_deps')):
            raise RuntimeError('Pip build closure identity collision')
        if not groups[child]['required']:
            raise RuntimeError('optional Pip closure is mandatory for a build')
    return sorted(children)


def _discover_pip_alternatives(groups, baseline, edges, batch, variants):
    """Prove options independently, including any newly reachable build closures."""
    candidates = {key: [{**choice, 'build_groups': sorted(edges[key])}]
                  for key, choice in baseline.items()}
    frontier = dict(groups)
    alternatives_done = 0
    sources_done = 0
    builds_done = 0
    while frontier:
        pending = {}
        unsolved = {key: group for key, group in frontier.items() if key not in candidates}
        if unsolved:
            newly_planned = batch(unsolved, phase='plan', stage='Pip alternative build planning',
                                  before=builds_done, total=builds_done + len(unsolved),
                                  details='required PEP 517 closures')
            builds_done += len(newly_planned)
            newly_proved = batch(unsolved, phase='sources', stage='Pip alternative source evidence',
                                 before=sources_done, total=sources_done + len(unsolved),
                                 details='required PEP 517 metadata', choices=newly_planned)
            sources_done += len(newly_proved)
            for key, choice in sorted(newly_proved.items()):
                candidates[key] = [{**choice, 'build_groups': _pip_build_groups(key, groups, choice, pending)}]
        visible = {key: choices[0] for key, choices in candidates.items()}
        for variant in range(1, variants):
            hints = {key: hint for key in sorted(frontier)
                     if (hint := _pip_trial_preferences(key, groups[key], visible, variant)) is not None}
            if not hints:
                continue
            results = batch(hints, phase='plan', stage='Pip alternatives',
                            before=alternatives_done, total=alternatives_done + len(hints),
                            details='verified Rust exploration variants', preferences=hints)
            alternatives_done += len(results)
            distinct = {key: choice for key, choice in results.items()
                        if choice['status'] != 'optional-failed' and all(
                            _global_pip_artifacts(choice) != _global_pip_artifacts(previous)
                            for previous in candidates[key])}
            if not distinct:
                continue
            proved = batch(distinct, phase='sources', stage='Pip alternative source evidence',
                           before=sources_done, total=sources_done + len(distinct),
                           details='verified PEP 517 metadata', choices=distinct)
            sources_done += len(proved)
            for key, choice in sorted(proved.items()):
                candidates[key].append({**choice, 'build_groups': _pip_build_groups(key, groups, choice, pending)})
        frontier = pending
    return candidates


def _write_pip_exploration(pool, roots, groups, candidates, baseline, *, deferred=()):
    artifacts = {}
    for alternatives in candidates.values():
        for choice in alternatives:
            for package in choice.get('packages', ()):
                _record_pip_archive(artifacts, package)
    for sha, row in artifacts.items():
        path = pool.objects / sha[:2] / sha
        if path.is_symlink():
            raise RuntimeError('unsafe explored Pip artifact')
        if pool.available(sha):
            size = pool.verify_object(sha)
            if row['size'] is not None and row['size'] != size:
                raise RuntimeError('verified local Pip size differs from exploration')
            row['size'] = size
            pool.reference(sha, 'python-exploration', 'verified-cas', size)
        if row['size'] is None:
            raise RuntimeError('Pip exploration lacks a verified archive size: ' + sha)
        row['urls'] = sorted(row['urls'])
    record = {'schema': 3, 'operation_id': pool.operation_id, 'roots': sorted(roots), 'groups': groups,
              'resolver_runtime': _resolver_runtime_identity(),
              'candidates': candidates, 'artifacts': artifacts,
              'baseline': sorted(baseline), 'metadata_only': sorted(deferred),
              'native_inputs': getattr(pool, 'native_inputs', None)}
    write_new(pool.stage / 'metadata/pip-exploration.json', json.dumps(record, sort_keys=True))


def _collect_native_archive_evidence(pool):
    """Record native archive candidates before the acquisition plan is locked.

    This is deliberately not a certificate of a runnable recipe. Deferred
    bytes, source builds without a retained wheel and the Golden filesystem
    remain explicit gaps. A wheelhouse is not an installed environment.
    """
    module = _native_requirements_module()
    inspector = digest(Path(module.__file__))
    catalog = json.loads((pool.stage / 'metadata/pip-exploration.json').read_bytes())
    archives = {}

    def register(sha, kind, filename, size):
        if (not SHA.fullmatch(sha) or not isinstance(filename, str)
                or Path(filename).name != filename or filename in ('', '.', '..')
                or type(size) is not int or size < 0):
            raise RuntimeError('invalid native archive identity')
        row = {'kind': kind, 'filename': filename, 'size': size}
        if archives.setdefault(sha, row) != row:
            raise RuntimeError('conflicting native archive identity: ' + sha)

    def pip_rows(rows):
        for row in rows:
            sha = row['sha256']
            if row['kind'] not in ('wheel', 'sdist'):
                raise RuntimeError('unknown Pip native archive format')
            size = (catalog['artifacts'][sha]['size'] if sha in catalog['artifacts']
                    else pool.links[sha]['size'])
            register(sha, row['kind'], row['filename'], size)

    for choices in catalog['candidates'].values():
        for choice in choices:
            pip_rows(choice.get('packages', ()))
    for checkpoint in sorted((pool.stage / 'metadata').glob('pip-plan-*.json')):
        pip_rows(json.loads(checkpoint.read_bytes())['packages'])
    for sha, row in pool._planned_conda.items():
        register(sha, 'conda', urllib.parse.unquote(Path(urllib.parse.urlsplit(row['url']).path).name), row['size'])
    for sha, row in pool._planned_apt.items():
        register(sha, 'deb', row['filename'], row['size'])
    # Only the private payloads recorded in the signed APT transaction are
    # admitted here. The archive index does not claim that every member of
    # a privately extracted Debian package is installed in the target.
    for row in pool._metadata_apt_closure['resolved']:
        if 'private_libraries' not in row:
            continue
        sha = row['sha256']
        names = {urllib.parse.unquote(Path(urllib.parse.urlsplit(url).path).name)
                 for url, value in pool.by_url.items() if value == sha}
        if len(names) != 1:
            raise RuntimeError('private native archive lacks its unique origin filename')
        register(sha, 'deb', names.pop(), pool.links[sha]['size'])

    def inspect(sha, path, row):
        identity = {'schema': 1, 'inspector_sha256': inspector, 'sha256': sha, **row}
        key = hashlib.sha256(_planned_json(identity)).hexdigest()
        relative = Path('metadata/native-archive-inspections') / (key + '.json')
        previous = _native_checkpoint(pool, relative)
        if previous is not None:
            if (previous.get('identity') != identity or set(previous) != {'identity', 'inspection'}
                    or set(previous['inspection']) != {'elf', 'aliases'}):
                raise RuntimeError('retained native archive inspection differs')
            record = previous
        else:
            report = json.loads(_native_discovery_command([sys.executable, '-I', '-B', module.__file__,
                'inspect-elf-archive', path, row['filename'], row['kind'], pool.stage]))
            if not isinstance(report, dict) or set(report) != {'elf', 'aliases'}:
                raise RuntimeError('invalid native archive inspection')
            record = {'identity': identity, 'inspection': report}
        raw = _planned_json(record)
        if (pool.stage / relative).is_file():
            if (pool.stage / relative).read_bytes() != raw:
                raise RuntimeError('native archive receipt encoding differs')
        else:
            write_new(pool.stage / relative, raw)
        return {'status': 'inspected', 'receipt': relative.as_posix(),
                'receipt_sha256': hashlib.sha256(raw).hexdigest()}

    result, built = {}, []
    _pool_progress('Native archive evidence', 0, len(archives), 'archives')
    for number, (sha, row) in enumerate(sorted(archives.items()), 1):
        path = pool.objects / sha[:2] / sha
        if row['kind'] == 'sdist':
            evidence = {'status': 'source-archive'}
        elif pool.available(sha):
            if pool.verify_object(sha) != row['size']:
                raise RuntimeError('native archive size differs: ' + sha)
            if sha not in pool.links:
                # CAS lookup is local. Preserve admitted exploratory bytes
                # independently of whether optimization later selects them.
                category = {'wheel': 'python-exploration', 'conda': 'conda-exploration', 'deb': 'apt'}[row['kind']]
                pool.reference(sha, category, 'native-archive-evidence', row['size'])
            evidence = inspect(sha, path, row)
        else:
            evidence = {'status': 'uninspected'}
        result[sha] = {**row, **evidence}
        _pool_progress('Native archive evidence', number, len(archives), 'archives')
    for (target, source), row in sorted(getattr(pool, '_native_elf_built_wheels', {}).items()):
        path, sha = row['path'], row['sha256']
        if digest(path) != sha:
            raise RuntimeError('exploratory wheel changed before native inspection')
        evidence = inspect(sha, path, {'kind': 'wheel', 'filename': row['filename'],
                                      'size': path.stat().st_size})
        built.append({'target_fingerprint': target, 'source_sha256': source,
                      'wheel_sha256': sha, **evidence})
    write_new(pool.stage / 'metadata/native-archive-evidence.json', _planned_json({
        'schema': 1, 'inspector_sha256': inspector,
        'coverage': 'archive-candidates-not-loader-proof',
        'golden': 'uninspected', 'archives': result, 'built_wheels': built}))



def _native_loading_recipe_contexts(catalog, task_plan, plans):
    """Describe ordered dependency requests and their exact candidate archives.

    A wheelhouse is an allowed input set, never an installed population.
    Repeated transactions and versions in different transactions are legal.
    The common image is created from the final locked Conda transaction;
    catalogue-only, build-only and other interpreter groups are not installs
    into that prefix. Local project metadata requests remain explicitly marked.
    """
    inventory = {'operation_id': catalog['operation_id'], 'task_plan': task_plan}
    roots, frozen = pip_exploration_roots(inventory, catalog, plans)
    candidates, task_roots, frozen = pip_recipe_scopes(inventory, catalog, plans, roots, frozen)
    result = {}
    for task, row in sorted(task_plan.items()):
        target = row['target']
        actions = row['native_pip_actions']
        if not isinstance(actions, list):
            raise RuntimeError('invalid ordered Pip actions: ' + task)
        transactions, used = [], set()
        for action in actions:
            if action['action'] == 'uninstall':
                transactions.append(action)
                continue
            if action['action'] != 'install' or action['group'] not in row['pip_steps']:
                raise RuntimeError('invalid native Pip transaction: ' + task)
            key = action['group']
            group = catalog['groups'].get(key)
            if group is None:
                plan = json.loads(plans[key])
                group = {'target': plan['target'], 'requirements': plan['requested'],
                         'constraints': plan['constraints'], 'no_deps': plan['no_deps']}
            if group['target'] != target or ('--no-deps' in action['options']) != group['no_deps']:
                raise RuntimeError('native Pip transaction differs from its target/flags: ' + task)
            used.add(key)
            transactions.append({**action, 'requirements': group['requirements'],
                                 'constraints': group['constraints']})
        runtime_names = {_normalized_package_name(package['name']) for key in used
                         for choice in candidates[key] for package in choice['packages']}
        scopes = result[task] = {}
        for indexes in pip_exploration_assignments({'candidates': candidates}, task_roots[task], frozen):
            files = _pip_recipe_wheelhouse(candidates, task_roots[task], indexes)
            if files is None:
                continue
            scope = pip_assignment_identity(files)
            reachable = _reachable_pip_choices(candidates, task_roots[task], indexes)
            archive_rows, conflicts = {}, set()
            for key, choice in reachable.items():
                names = {}
                for package in choice['packages']:
                    name = _normalized_package_name(package['name'])
                    sha = package['sha256']
                    # Reject competing artifacts inside one selected closure,
                    # not a legitimate replacement across two transactions.
                    if key in used and names.setdefault(name, sha) != sha:
                        conflicts.add(key + ':' + name)
                    record = {field: package[field] for field in ('name', 'version', 'kind', 'filename', 'sha256', 'url')}
                    record['name'] = name
                    previous = archive_rows.get(package['filename'])
                    if previous is not None:
                        if {k: v for k, v in previous.items() if k != 'url'} != {k: v for k, v in record.items() if k != 'url'}:
                            raise RuntimeError('conflicting native wheelhouse archive identity')
                        # Multiple authenticated origins of identical bytes are
                        # equivalent. Canonicalize provenance, not a version.
                        record['url'] = min(previous['url'], record['url'])
                    archive_rows[package['filename']] = record
            if {name: package['sha256'] for name, package in archive_rows.items()} != files:
                raise RuntimeError('native replay inputs differ from scoped wheelhouse')
            packages = [archive_rows[name] for name in sorted(archive_rows)]
            context = {'target': target, 'env_hash': row['env_hash'],
                       'packages': [package for package in packages if package['name'] in runtime_names],
                       'wheelhouse': packages, 'transactions': transactions,
                       'conflicts': sorted(conflicts),
                       'excluded_steps': sorted((set(row['pip_steps']) - used) |
                                                set(row['environment_pip_steps']) |
                                                set(row.get('pip_optional_steps', ())) |
                                                set(row.get('vcs_pip_steps', ())))}
            entries = scopes.setdefault(scope, {})
            entries[pip_assignment_identity(context)] = context
    return result


def _native_cross_wheel_edges(module, inspections, packages):
    shas = {row['sha256'] for row in packages}
    if not shas <= inspections.keys():
        raise RuntimeError('native loading population contains an unknown archive')
    graph = module.native_link_candidates(inspections, shas)
    edges = [row for row in graph['requirements']
             if inspections[row['archive_sha256']]['kind'] == 'wheel'
             and any(provider['kind'] == 'wheel' and provider['archive_sha256'] != row['archive_sha256']
                     and 'filename' in provider['matches'] and 'soname' in provider['matches']
                     for provider in row['candidates'])]
    return edges, graph['uninspected']


def _native_replay_inventory(python, runtime):
    # The native executor merges stdout and stderr. Keep warnings separate
    # from the machine-readable inventory while preserving command failures.
    raw = _native_run([python, '-I', '-B', '-c',
        'import subprocess,sys; p=subprocess.run([sys.executable,"-m","pip","list","--format=json"], '
        'stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True); sys.stdout.buffer.write(p.stdout)'],
        runtime, interpreter=python)
    rows = json.loads(raw)
    result = {}
    for row in rows:
        name = _normalized_package_name(row['name'])
        version = str(_packaging_symbols()[2](row['version']))
        if name in result:
            raise RuntimeError('ambiguous observed Pip population: ' + name)
        result[name] = version
    return dict(sorted(result.items()))


def _native_replay_install_receipt(report, wheelhouse, packages, after):
    """Authenticate Pip's observed installs, including local source inputs."""
    if report.get('version') != '1' or not isinstance(report.get('install'), list):
        raise RuntimeError('invalid native Pip install report')
    admitted = {row['filename']: row for row in packages}
    installed = {}
    for row in report['install']:
        origin = row['download_info']
        parsed = urllib.parse.urlsplit(origin['url'])
        path = Path(urllib.parse.unquote(parsed.path))
        name = _normalized_package_name(row['metadata']['name'])
        version = str(_packaging_symbols()[2](row['metadata']['version']))
        expected = admitted.get(path.name)
        if (parsed.scheme != 'file' or parsed.netloc or parsed.query or parsed.fragment
                or path.parent != wheelhouse or expected is None
                or expected['name'] != name or str(_packaging_symbols()[2](expected['version'])) != version
                or origin.get('archive_info', {}).get('hashes', {}).get('sha256') != expected['sha256']
                or name in installed or after.get(name) != version):
            raise RuntimeError('observed Pip installation differs from admitted archive: ' + name)
        installed[name] = {'sha256': expected['sha256'], 'version': version}
    return dict(sorted(installed.items()))


def _replay_native_pip_transactions(python, runtime, wheelhouse, context, scratch):
    """Observe sequential package transactions; never force-install a closure."""
    receipts = []
    before = _native_replay_inventory(python, runtime)
    for number, action in enumerate(context['transactions']):
        if action['action'] == 'uninstall':
            names = sorted({_normalized_package_name(name) for name in action['names']})
            _native_run([python, '-m', 'pip', 'uninstall', '--yes', *names], runtime, interpreter=python)
            after = _native_replay_inventory(python, runtime)
            if set(names) & after.keys() or any(after.get(name) != version for name, version in before.items() if name not in names):
                raise RuntimeError('observed Pip uninstall differs from its request')
            installed = {}
        elif action['action'] == 'install':
            report = scratch / ('install-' + str(number) + '.json')
            constraints = scratch / ('constraints-' + str(number) + '.txt')
            options = list(action['options'])
            if action['constraints']:
                write_new(constraints, '\n'.join(normalize_legacy_source_requirement(row) for row in action['constraints']) + '\n')
                options.extend(('--constraint', str(constraints)))
            requirements = [str(_parse_registry_requirement(row)) for row in action['requirements']]
            transaction_context = {'kind': 'native-loading-transaction', 'env_hash': context['env_hash'],
                                   'transaction': number, 'action': action}
            _native_run([python, '-m', 'pip', 'install', '--no-index', '--find-links', str(wheelhouse),
                         '--report', report, *options, *requirements],
                        {**runtime, '_native_source_context': transaction_context}, interpreter=python)
            after = _native_replay_inventory(python, runtime)
            installed = _native_replay_install_receipt(json.loads(report.read_bytes()), wheelhouse,
                                                        context['wheelhouse'], after)
            if (any(name not in after for name in before)
                    or any(name not in installed and before.get(name) != version for name, version in after.items())):
                raise RuntimeError('Pip population changed outside its observed install report')
        else:
            raise RuntimeError('unknown native Pip transaction')
        receipts.append({'action': action, 'before': before, 'installed': installed, 'after': after})
        before = after
    return receipts, before


def _probe_native_loading_population(pool, context, *, budget):
    """Replay ordered dependency requests in one disposable metadata prefix."""
    target = _coerce_target(context['target'])
    _, packages, _ = _locked_metadata_transaction(pool, target)
    runtime = _native_pool_runtime(pool)
    _native_locked_python(pool, target)
    conda = _native_bootstrap(pool, runtime)
    paths = []
    for sha in packages:
        row = pool.conda_lock['artifacts'][sha]
        pool.download(row['url'], 'conda-exploration', 'native-loading', sha=sha)
        archive = _conda_archive_path(runtime['root'] / 'archives', row)
        archive.parent.mkdir(parents=True, exist_ok=True)
        pool.link_verified_object(sha, archive)
        paths.append(archive.as_uri())
    import secrets
    from runpy import run_path
    identity = secrets.token_hex(16)
    prefix = runtime['guest_local'] / 'envs' / ('native-loading-' + identity)
    with tempfile.TemporaryDirectory(prefix='native-loading-', dir=runtime['root']) as raw:
        scratch = Path(raw)
        explicit = scratch / 'conda.explicit'
        write_new(explicit, '@EXPLICIT\n' + '\n'.join(paths) + '\n')
        wheelhouse = scratch / 'wheelhouse'
        wheelhouse.mkdir()
        for row in context['wheelhouse']:
            sha = row['sha256']
            pool.download(row['url'], 'python-exploration', 'native-loading', sha=sha)
            pool.link_verified_object(sha, wheelhouse / row['filename'])
        # Build-isolation subprocesses must see the same offline wheelhouse.
        # Do not reuse a wheel built in a different candidate configuration.
        environment = {**runtime['env'], 'PIP_NO_INDEX': '1', 'PIP_FIND_LINKS': str(wheelhouse),
                       'PIP_NO_CACHE_DIR': '1'}
        replay_runtime = {**runtime, 'env': environment, '_native_source_context':
                          {'kind': 'native-loading-replay', 'env_hash': context['env_hash']}}
        source = Path(__file__).resolve().parents[1]
        os_tools = run_path(str(source / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/os_packages.py'))
        try:
            with runtime['conda_install_lock']:
                _native_run([conda.parent / 'python', '-m', 'conda', 'create', '--offline', '--yes', '--copy',
                             '--prefix', prefix, '--file', explicit], runtime, interpreter=conda.parent / 'python')
            python = prefix / 'bin/python'
            try:
                receipts, installed = _replay_native_pip_transactions(python, replay_runtime, wheelhouse, context, scratch)
            except _native_guest_module().NativePipTransactionRejected as error:
                return {'rejected_transaction': {'context': error.context, 'exit_code': error.exit_code,
                                                 'detail': str(error)}}
            for sha in {record['sha256'] for receipt in receipts for record in receipt['installed'].values()}:
                pool.verify_object(sha)
            # Select by the *observed* installed population, not by an archive
            # union. Include any build/runtime candidates actually installed by Pip.
            names = {package['name'] for package in context['packages']}
            names.update(name for receipt in receipts for name in receipt['installed'])
            request = {'prefix': str(prefix), 'selected': sorted(names & installed.keys()),
                       'scope': os_tools['native_scope']('environment', context['env_hash']), 'budget': budget}
            request_path = scratch / 'native-loading.json'
            write_new(request_path, _planned_json(request))
            result = json.loads(pool.native_guest.run([request_path], replay_runtime, native_loading=True))
            return {'transactions': receipts, 'installed': installed, 'result': result}
        finally:
            _native_run(['/usr/bin/python3', '-I', '-B', '-c',
                         'import pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); '
                         'p.is_symlink() and sys.exit(1); shutil.rmtree(p) if p.is_dir() else None', prefix], runtime)


def _collect_native_loading_options(pool, task_plan):
    module = _native_requirements_module()
    name = 'metadata/native-archive-evidence.json'
    inspections, _built = module.read_native_archive_evidence(pool.stage, expected_manifest_sha256=digest(pool.stage / name))
    catalog = json.loads((pool.stage / 'metadata/pip-exploration.json').read_bytes())
    plans = {path.stem.removeprefix('pip-plan-'): path.read_bytes()
             for path in sorted((pool.stage / 'metadata').glob('pip-plan-*.json'))}
    contexts = _native_loading_recipe_contexts(catalog, task_plan, plans)
    root = Path(__file__).resolve().parents[1]
    policy = tomllib.loads((root / 'config/preparation.toml').read_text())['acquisition']
    budget = policy['native_loading_max_configurations']
    if type(budget) is not int or budget < 1:
        raise RuntimeError('invalid native loading exploration budget')
    adapter = root / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    legacy_paths = tuple(path.relative_to(root).as_posix() for path in
                         (Path(__file__).resolve(), root / 'scripts/native_guest_execution.py',
                          root / 'scripts/native_requirements.py', adapter / 'guest_runtime.py',
                          adapter / 'os_packages.py'))
    validator, historical = _scoped_checkpoint_identity(pool, 'native-loading')
    options, memo, graphs = {}, {}, {}
    total = sum(len(rows) for rows in contexts.values())
    completed = 0
    for task, scopes in contexts.items():
        options[task] = {}
        for scope, populations in scopes.items():
            edges, uninspected = [], set()
            for context in populations.values():
                archive_set = tuple(sorted({package['sha256'] for package in context['packages']}))
                if archive_set not in graphs:
                    graphs[archive_set] = _native_cross_wheel_edges(module, inspections, context['packages'])
                found, unknown = graphs[archive_set]
                edges.extend(found)
                uninspected.update(unknown)
            row = {'coverage': 'targeted-cross-wheel-edges', 'uninspected': sorted(uninspected)}
            if not edges:
                row.update(status='not-targeted', certificates=[])
            elif len(populations) != 1 or any(context['conflicts'] for context in populations.values()):
                row.update(status='unproved-population', certificates=[])
            else:
                context, = populations.values()
                identity = {'schema': 3, 'context': context, 'validator': validator,
                            'native_inputs': pool.native_inputs, 'budget': budget}
                key = pip_assignment_identity(identity)
                if key not in memo:
                    checkpoint = Path('metadata/native-loading-probes') / (key + '.json')
                    previous = _native_checkpoint(pool, checkpoint)
                    stored = _persistent_computation_result('native-loading-probes', key)
                    if stored is not None:
                        previous = _agree_checkpoint(previous, stored)
                    for origin, sources in historical:
                        if not set(legacy_paths) <= sources.keys():
                            continue
                        old_identity = {**identity, 'schema': 2,
                                        'validator': {name: sources[name] for name in legacy_paths}}
                        old_key = pip_assignment_identity(old_identity)
                        old_path = checkpoint.with_name(old_key + '.json')
                        value = _checkpoint_from_origin(origin, old_path)
                        if value is None:
                            continue
                        if set(value) != {'identity', 'probe'} or value['identity'] != old_identity:
                            raise RuntimeError('historical native loading checkpoint differs from its inputs')
                        previous = _agree_checkpoint(previous, {'identity': identity, 'probe': value['probe']})
                    if previous is None:
                        previous = {'identity': identity, 'probe': _probe_native_loading_population(pool, context, budget=budget)}
                    if previous['identity'] != identity:
                        raise RuntimeError('native loading checkpoint differs from its inputs')
                    if not (pool.stage / checkpoint).is_file():
                        write_new(pool.stage / checkpoint, _planned_json(previous))
                    memo[key] = previous['probe']
                probe = memo[key]
                if 'rejected_transaction' in probe:
                    row.update(status='unresolved', certificates=[], probe=key,
                               rejected_transaction=probe['rejected_transaction'])
                else:
                    report = probe['result']
                    if (report['schema'] != 1 or report['coverage'] != 'observed-python-extension-roots'):
                        raise RuntimeError('invalid native loading probe coverage')
                    alternatives = [] if report['unresolved_executables'] else [
                        {'schema': 1, 'roots': report['roots'], **choice} for choice in report['alternatives']]
                    row.update(status='proved' if alternatives else 'unresolved', certificates=alternatives,
                               probe=key, installed=probe['installed'])
            options[task][scope] = row
            completed += 1
            _pool_progress('Native loading exploration', completed, total, 'scopes')
    write_new(pool.stage / 'metadata/native-loading-options.json', _planned_json({'schema': 1, 'options': options}))


def native_loading_admissible_options(recipes, options):
    if options.get('schema') != 1 or options['options'].keys() != recipes.keys():
        raise RuntimeError('native loading options differ from explored recipe coverage')
    result = {}
    for task, rows in recipes.items():
        native = options['options'][task]
        if native.keys() != rows.keys():
            raise RuntimeError('native loading scopes differ from explored wheelhouses: ' + task)
        for key, row in native.items():
            if (row['coverage'] != 'targeted-cross-wheel-edges'
                    or row['status'] not in ('not-targeted', 'unproved-population', 'proved', 'unresolved')
                    or bool(row['certificates']) != (row['status'] == 'proved')):
                raise RuntimeError('invalid native loading option: ' + task + ':' + key)
        result[task] = {key: files for key, files in rows.items()
                        if native[key]['status'] in ('proved', 'not-targeted')}
        if not result[task]:
            raise RuntimeError('no certified native loading configuration for ' + task + ': ' +
                               repr({key: row['status'] for key, row in native.items()}))
    return result


def project_native_loading_plan(inventory, options, recipes):
    selected = {}
    for task, scope in sorted(recipes.items()):
        row = options['options'][task][scope]
        if row['status'] == 'proved':
            # All alternatives already loaded the exact roots. Prefer the
            # smallest set of explicit bindings; stable digest breaks a tie.
            certificate = min(row['certificates'], key=lambda value: (len(value['bindings']), pip_assignment_identity(value)))
        elif row['status'] == 'not-targeted':
            certificate = {'schema': 1, 'roots': {}, 'bindings': {}, 'mapped': {}}
        else:
            raise RuntimeError('selected native loading scope was not admitted: ' + task)
        selected[task] = {'scope': scope, 'status': row['status'], 'uninspected': row['uninspected'],
                          'certificate': certificate}
    plan = {'schema': 1, 'recipes': selected}
    name = 'metadata/native-loading-plan.json'
    raw = _planned_json(plan)
    files = {row['path']: row for row in inventory['files']}
    if name in files:
        raise RuntimeError('unexpected preexisting native loading plan')
    files[name] = {'path': name, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)}
    return {**inventory, 'files': [row for _, row in sorted(files.items())]}, {name: plan}


def _compile_alternate_pip_sources(groups, baseline, candidates, batch):
    baseline_choices = {key: candidates[key][0] for key in baseline}
    witnessed = {(_target_fingerprint(groups[key]['target']), row['sha256'])
                 for key, choice in baseline.items() for row in choice.get('packages', ())
                 if row['kind'] == 'sdist'}
    pending = {}
    for key, alternatives in sorted(candidates.items()):
        for choice in alternatives:
            for record in choice.get('packages', ()):
                if record['kind'] != 'sdist':
                    continue
                identity = _target_fingerprint(groups[key]['target']), record['sha256']
                if identity not in witnessed:
                    witnessed.add(identity)
                    pending.setdefault(key, {'packages': []})['packages'].append(record)
    if not pending:
        return
    results = batch(pending, phase='compile', stage='Pip alternative source compilation',
                    before=0, total=len(pending), details='locked target wheel builds', choices=pending)
    rejected = {}
    for key, failures in sorted(results.items()):
        records = {record['sha256']: record for record in pending[key]['packages']}
        for sha, diagnostic in sorted(failures.items()):
            record = records[sha]
            rejected[_target_fingerprint(groups[key]['target']), sha] = diagnostic
            print('[pool] incompatible Pip source excluded: ' + json.dumps({
                'closure': key, 'name': record['name'], 'version': record['version'],
                'sha256': sha, 'target': groups[key]['target'], 'diagnostic': diagnostic},
                sort_keys=True), file=sys.stderr, flush=True)
    if not rejected:
        return
    # Reject every option containing the same failed source for that target,
    # including options in closures other than the owner of the single build.
    for key, alternatives in candidates.items():
        fingerprint = _target_fingerprint(groups[key]['target'])
        candidates[key] = [choice for choice in alternatives if not any(
            (fingerprint, record['sha256']) in rejected for record in choice.get('packages', ())
            if record['kind'] == 'sdist')]
    # An alternative-only PEP 517 closure can lose its final option. Remove
    # all parent options that require it, transitively, before sealing.
    while True:
        unavailable = {key for key, choices in candidates.items() if not choices}
        if not unavailable:
            break
        if unavailable & baseline.keys():
            raise RuntimeError('baseline Pip closure has no compatible source assignment')
        for key in unavailable:
            del candidates[key]
            del groups[key]
        for key, alternatives in candidates.items():
            candidates[key] = [choice for choice in alternatives
                               if not unavailable.intersection(choice['build_groups'])]
    for key, choice in baseline_choices.items():
        if not candidates[key] or candidates[key][0] != choice:
            raise RuntimeError('source exclusion changed a baseline Pip closure')
    reachable = _pip_scope_reach(candidates, baseline)
    for key in candidates.keys() - reachable:
        del candidates[key]
        del groups[key]


def _reachable_pip_choices(candidates, roots, indexes):
    reachable = {}
    visiting = set()
    pending = [(key, False) for key in roots]
    while pending:
        key, expanded = pending.pop()
        choice = candidates[key][indexes[key]]
        if expanded:
            visiting.remove(key)
            reachable[key] = choice
        elif key in visiting:
            return None
        elif key not in reachable:
            visiting.add(key)
            pending.append((key, True))
            for child in choice['build_groups']:
                if candidates[child][indexes[child]]['status'] == 'optional-failed':
                    return None
                pending.append((child, False))
    return reachable


def pip_assignment_identity(indexes):
    return hashlib.sha256(_planned_json(indexes)).hexdigest()


def pip_exploration_assignments(catalog, roots, frozen):
    """Enumerate reachable build graphs independently of acquisition cost."""
    candidates = catalog['candidates']
    frontier = [({}, set(roots))]
    while frontier:
        indexes, pending = frontier.pop()
        while pending:
            key = min(pending)
            pending.remove(key)
            choices = candidates[key]
            if key not in frozen and len(choices) > 1:
                for index in range(len(choices) - 1, 0, -1):
                    variant = {**indexes, key: index}
                    children = set(choices[index]['build_groups']) - variant.keys()
                    frontier.append((variant, pending | children))
            indexes[key] = 0
            pending.update(set(choices[0]['build_groups']) - indexes.keys())
        if _reachable_pip_choices(candidates, roots, indexes) is not None:
            yield indexes


def _pip_compute_obligations(groups, reachable):
    """Count distinct source build inputs, not downloads or arbitrary weights.

    This is a structural CPU-work objective, not predicted CPU seconds.
    Build contexts include the exact reachable build dependencies and target.
    """
    builds = set()
    for key, choice in reachable.items():
        for package in choice.get('packages', ()):
            if package.get('kind') != 'sdist':
                continue
            target = _target_fingerprint(groups[key]['target'])
            children = set(choice['build_groups'])
            seen = set()
            while children:
                child = children.pop()
                if child not in seen:
                    seen.add(child)
                    children.update(reachable[child]['build_groups'])
            dependencies = tuple(sorted({row['sha256'] for child in seen
                                         for row in reachable[child]['packages']}))
            builds.add((target, package['sha256'], dependencies))
    return len(builds)


def _global_pip_choose(candidates, roots, artifacts, cached, frozen=(), *, seed, admissible=None, fixed_objects=(), groups=None):
    """Lexicographic cost search over discovered choices, with no weighted tradeoff."""
    roots = tuple(roots)
    keys = sorted(candidates)
    fixed_objects = set(fixed_objects)
    if not set(roots) <= candidates.keys() or any(not choices for choices in candidates.values()):
        raise ValueError('incomplete verified Pip candidate graph')
    for alternatives in candidates.values():
        for choice in alternatives:
            if not set(choice['build_groups']) <= candidates.keys():
                raise ValueError('unexplored Pip build closure')
            for package in choice.get('packages', ()):
                archive = artifacts[package['sha256']]
                if type(archive['size']) is not int or archive['size'] < 0:
                    raise ValueError('verified Pip archive lacks an exact size')

    def evaluate(indexes):
        reachable = _reachable_pip_choices(candidates, roots, indexes)
        if reachable is None:
            return None
        # Only reachable choices are projected into the published inventory.
        # Unreachable choices must not influence the recipe admission predicate.
        effective = {key: indexes[key] if key in reachable else 0 for key in keys}
        if admissible is not None and not admissible(effective):
            return None
        selected = {row['sha256'] for choice in reachable.values()
                    for row in choice.get('packages', ())} - fixed_objects
        missing = selected - cached
        cpu = _pip_compute_obligations(groups, reachable)
        return (sum(artifacts[sha]['size'] for sha in missing), cpu,
                sum(artifacts[sha]['size'] for sha in selected),
                len(missing), len(selected)), reachable

    def improve(indexes, result):
        while True:
            changed = False
            for key in keys:
                if key in frozen:
                    continue
                best_index = indexes[key]
                best_result = result
                for index in range(len(candidates[key])):
                    if index == indexes[key]:
                        continue
                    variant = evaluate({**indexes, key: index})
                    if variant is not None and variant[0] < best_result[0]:
                        best_index, best_result = index, variant
                if best_index != indexes[key]:
                    indexes[key] = best_index
                    result = best_result
                    changed = True
            if not changed:
                return result[0], tuple(indexes[key] for key in keys), result[1]

    if (seed.keys() != candidates.keys() or any(
            type(index) is not int or not 0 <= index < len(candidates[key])
            or key in frozen and index != 0 for key, index in seed.items())):
        raise ValueError('invalid certified Pip optimizer seed')
    initial = evaluate(seed)
    if initial is None:
        raise ValueError('certified Pip optimizer seed is not admissible')
    # The proved seed is always a participant in the original multistart
    # coordinate search, not a recovery path after an unsuccessful search.
    outcomes = [improve(dict(seed), initial)]
    seeds = ({key: 0 for key in keys},
             {key: 0 if key in frozen else len(candidates[key]) - 1 for key in keys})
    seen = {tuple(seed[key] for key in keys)}
    for indexes in seeds:
        signature = tuple(indexes[key] for key in keys)
        if signature in seen:
            continue
        seen.add(signature)
        result = evaluate(indexes)
        if result is not None:
            outcomes.append(improve(indexes, result))
    return min(outcomes, key=lambda outcome: outcome[:2])[2]


def _planned_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode() + b'\n'


def pip_exploration_roots(inventory, catalog, published_plans):
    groups, candidates = catalog['groups'], catalog['candidates']
    if (catalog['schema'] != 3 or catalog['operation_id'] != inventory['operation_id']
            or groups.keys() != candidates.keys() or not set(catalog['roots']) <= groups.keys()
            or any(not choices for choices in candidates.values())
            or any(not set(choice['build_groups']) <= groups.keys()
                   for choices in candidates.values() for choice in choices)):
        raise RuntimeError('Pip exploration catalog differs from the admitted inventory')
    frozen = set()
    pending = {key for key, plan in published_plans.items() if key not in groups}
    visited = set()
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        if key in groups:
            frozen.add(key)
        pending.update(json.loads(published_plans[key]).get('build_plans', {}))
    for key in frozen:
        choice = candidates[key][0]
        old = json.loads(published_plans[key])
        if set(_global_pip_artifacts(choice)) != {row['sha256'] for row in old['packages']}:
            raise RuntimeError('independent verified Pip plan differs from its exploration baseline')
    # A closure first discovered as a build dependency can subsequently be
    # consumed directly by a VCS or task recipe. It remains a root regardless
    # of whether the selected parent still reaches it.
    consumed = {key for row in inventory['task_plan'].values()
                for field in ('pip_steps', 'pip_optional_steps', 'pip_build_steps',
                              'vcs_pip_steps', 'environment_pip_steps')
                for key in row.get(field, ())}
    return sorted(set(catalog['roots']) | frozen | (consumed & groups.keys())), frozen


def _pip_scope_reach(candidates, roots):
    pending = set(roots)
    reached = set()
    while pending:
        key = pending.pop()
        reached.add(key)
        pending.update(child for choice in candidates[key] for child in choice['build_groups']
                       if child not in reached)
    return reached


def pip_recipe_scopes(inventory, catalog, published_plans, roots, frozen):
    """Define the wheelhouse actually mounted in each disposable recipe guest."""
    candidates = dict(catalog['candidates'])
    fixed = set(published_plans) - candidates.keys()
    for key in fixed:
        plan = json.loads(published_plans[key])
        candidates[key] = [{'status': 'optional-failed' if plan.get('optional_failed') else 'reused',
                            'packages': plan['packages'], 'build_groups': sorted(plan.get('build_plans', {}))}]
    task_roots = {task: set().union(*(row.get(field, ()) for field in
                                    ('pip_steps', 'pip_optional_steps', 'pip_build_steps', 'vcs_pip_steps')))
                  for task, row in inventory['task_plan'].items()}
    environment = {key for row in inventory['task_plan'].values() for key in row['environment_pip_steps']}
    claimed = set().union(*task_roots.values()) | environment
    shared = (set(roots) | fixed) - _pip_scope_reach(candidates, claimed)
    shared_fixed = _pip_scope_reach({key: choices[:1] for key, choices in candidates.items()}, shared)
    return (candidates, {task: sorted(keys | shared) for task, keys in task_roots.items()},
            frozen | fixed | shared_fixed)


def _pip_recipe_wheelhouse(candidates, roots, indexes):
    selected = _reachable_pip_choices(candidates, roots, indexes)
    if selected is None:
        return None
    files = {}
    for choice in selected.values():
        for row in choice['packages']:
            name, sha = row['filename'], row['sha256']
            if not name or Path(name).name != name or name in ('.', '..'):
                raise RuntimeError('invalid scoped Pip filename: ' + name)
            if files.setdefault(name, sha) != sha:
                return None
    return files


def pip_recipe_options(candidates, task_roots, frozen):
    catalog = {'candidates': candidates}
    result = {}
    for task, roots in sorted(task_roots.items()):
        options = {}
        for indexes in pip_exploration_assignments(catalog, roots, frozen):
            files = _pip_recipe_wheelhouse(candidates, roots, indexes)
            if files is not None:
                options.setdefault(pip_assignment_identity(files), files)
        if not options:
            raise RuntimeError('no viable scoped Pip wheelhouse for ' + task)
        result[task] = options
    return result


def _pip_recipe_proof(candidates, roots, indexes):
    wheelhouse = _pip_recipe_wheelhouse(candidates, roots, indexes)
    return None if wheelhouse is None else pip_assignment_identity(wheelhouse)


def _join_pip_proof_relations(relations):
    """Find one consistent witness, without multiplying independent relations.

    A row fixes only choices reachable under that local assignment. Omitted
    choices are unconstrained. Solve connected variable components separately;
    within a component, branch on the most constrained outstanding relation.
    """
    consumers = defaultdict(set)
    variables = []
    for number, rows in enumerate(relations):
        keys = {key for row in rows for key, _ in row}
        variables.append(keys)
        for key in keys:
            consumers[key].add(number)
    pending = set(range(len(relations)))
    witness = {}
    while pending:
        frontier = {min(pending)}
        component = set()
        while frontier:
            number = frontier.pop()
            if number in component:
                continue
            component.add(number)
            for key in variables[number]:
                frontier.update(consumers[key] - component)
        pending.difference_update(component)
        stack = [(component, {})]
        while stack:
            remaining, indexes = stack.pop()
            if not remaining:
                witness.update(indexes)
                break
            choice = None
            for number in sorted(remaining):
                compatible = [row for row in relations[number] if all(
                    key not in indexes or indexes[key] == index for key, index in row)]
                if not compatible:
                    choice = (number, compatible)
                    break
                if choice is None or len(compatible) < len(choice[1]):
                    choice = (number, compatible)
            number, compatible = choice
            for row in reversed(compatible):
                stack.append((remaining - {number}, {**indexes, **dict(row)}))
        else:
            raise RuntimeError('exploration has no globally consistent certified Pip assignment')
    return witness


def certified_pip_seed(catalog, roots, candidates, task_roots, frozen, certified):
    """Establish global feasibility in exploration, without optimizing costs."""
    choices = catalog['candidates']
    roots = tuple(roots)
    if certified.keys() != task_roots.keys():
        raise RuntimeError('exploration recipe proof coverage differs from its scopes')
    variables = {key for key, rows in choices.items() if key not in frozen and len(rows) > 1}
    relations = []

    def add_relation(keys, task=None):
        rows = set()
        for indexes in pip_exploration_assignments({'candidates': candidates}, keys, frozen):
            if task is not None and _pip_recipe_proof(candidates, keys, indexes) not in certified[task]:
                continue
            row = tuple(sorted((key, index) for key, index in indexes.items() if key in variables))
            if not row:
                # This local proof has no variable inputs: it holds for every
                # assignment to the other choices in the catalogue.
                return
            rows.add(row)
        if not rows:
            raise RuntimeError('no certified Pip assignment for ' + (task if task is not None else repr(keys)))
        relations.append(sorted(rows))

    for task, keys in sorted(task_roots.items()):
        add_relation(keys, task)
    # Metadata-only roots may have no consuming recipe. Their reachable
    # build graphs must nevertheless be acyclic and complete.
    recipe_roots = {key for keys in task_roots.values() for key in keys}
    for key in sorted(set(roots) - recipe_roots):
        add_relation((key,))
    seed = {**dict.fromkeys(choices, 0), **_join_pip_proof_relations(relations)}
    reachable = _reachable_pip_choices(choices, roots, seed)
    if reachable is None:
        raise RuntimeError('exploration witness has an invalid global Pip build graph')
    seed = {key: seed[key] if key in reachable else 0 for key in seed}
    indexes = {**dict.fromkeys(candidates, 0), **seed}
    if any(_pip_recipe_proof(candidates, keys, indexes) not in certified[task]
           for task, keys in task_roots.items()):
        raise RuntimeError('exploration witness does not cover the published recipe scopes')
    return seed


def choose_certified_pip_assignment(catalog, roots, candidates, task_roots, frozen, certified, *, seed, available, fixed_objects):
    fixed = {key: 0 for key in candidates.keys() - catalog['candidates'].keys()}
    relevant = {task: sorted(key for key in _pip_scope_reach(candidates, keys)
                             if key not in frozen and len(candidates[key]) > 1)
                for task, keys in task_roots.items()}
    memo = {task: {} for task in task_roots}

    def recipe_proofs(indexes):
        indexes = {**fixed, **indexes}
        chosen = {}
        for task, keys in task_roots.items():
            signature = tuple(indexes[key] for key in relevant[task])
            if signature not in memo[task]:
                memo[task][signature] = _pip_recipe_proof(candidates, keys, indexes)
            proof = memo[task][signature]
            if proof not in certified[task]:
                return None
            chosen[task] = proof
        return chosen

    choices = catalog['candidates']
    selected = _global_pip_choose(choices, roots, catalog['artifacts'], available, frozen,
                                  seed=seed, fixed_objects=fixed_objects, groups=catalog.get('groups'),
                                  admissible=lambda indexes: recipe_proofs(indexes) is not None)
    indexes = {key: choices[key].index(choice) for key, choice in selected.items()}
    proofs = recipe_proofs({**dict.fromkeys(choices, 0), **indexes})
    if proofs is None:
        raise RuntimeError('selected closure assignment has no complete recipe proofs')
    return indexes, proofs


def verify_pip_projection_inputs(inventory, catalog, published_plans, frozen, *, expected_runtime):
    """Prove every selectable closure and immutable origin before optimization."""
    groups, candidates, artifacts = (catalog[field] for field in ('groups', 'candidates', 'artifacts'))
    runtime = catalog['resolver_runtime']
    if runtime != expected_runtime:
        raise RuntimeError('Pip exploration resolver runtime differs from the fetch interpreter')
    origins = dict(inventory['url_index'])
    for key, group in sorted(groups.items()):
        target = _coerce_target(group['target'])
        expected = _pip_group_key(target, group['requirements'], group['constraints'], group['no_deps'],
                                  group.get('preferred_versions'), runtime)
        if key != expected:
            raise RuntimeError('Pip exploration closure key differs from its verified inputs: ' + key + ' != ' + expected)
        for choice in candidates[key][:1] if key in frozen else candidates[key]:
            children = set(choice['build_groups'])
            if set(_global_pip_child_groups(key, group, choice, resolver_runtime=runtime)) != children:
                raise RuntimeError('Pip exploration build requirements differ from their verified closures')
            if key in frozen and key in published_plans:
                old = json.loads(published_plans[key])
                if (set(old.get('build_plans', {})) != children or
                        any(child not in frozen or hashlib.sha256(published_plans[child]).hexdigest() != sha
                            for child, sha in old.get('build_plans', {}).items())):
                    raise RuntimeError('frozen Pip closure has different build plan identities')
                continue
            error = choice['error'] if choice['status'] == 'optional-failed' else None
            if error is not None and group['required']:
                raise RuntimeError('verified required Pip closure has no solution')
            # Logical graph validation only requires the child keys. Their
            # byte identities are bound when the already-proved choices are
            # projected in child-before-parent order.
            _pip_plan_data(target, group['requirements'], choice.get('packages', []),
                           constraints=group['constraints'], no_deps=group['no_deps'],
                           preferred_versions=group.get('preferred_versions'),
                           build_plans=dict.fromkeys(children), native_inputs=catalog['native_inputs'],
                           optional_failed=error, resolver_runtime=runtime)
            for package in choice.get('packages', []):
                sha, url = package['sha256'], package['url']
                artifact = artifacts[sha]
                if (type(artifact['size']) is not int or artifact['size'] < 0 or url not in artifact['urls']):
                    raise RuntimeError('selected Pip origin differs from the explored archive')
                _validate_https_endpoint(url, 'files.pythonhosted.org')
                if origins.setdefault(url, sha) != sha:
                    raise RuntimeError('conflicting immutable Pip archive origins during exploration')
                if sha in inventory['objects']:
                    expected = {'path': f'objects/sha256/{sha[:2]}/{sha}', 'size': artifact['size'], 'sha256': sha}
                    if inventory['objects'][sha] != expected:
                        raise RuntimeError('explored Pip object differs from the sealed inventory')


def _fixed_pip_provenance(inventory, groups, frozen):
    provenance = {category: dict(entries) for category, entries in inventory['provenance'].items()
                  if category not in ('python-exploration', 'conda-exploration')}
    for category in ('python', 'python-source'):
        entries = provenance.setdefault(category, {})
        for key in groups.keys() - frozen:
            entries.pop(key, None)
    return provenance


def pip_fixed_objects(inventory, catalog, frozen):
    return {sha for entries in _fixed_pip_provenance(inventory, catalog['groups'], frozen).values()
            for rows in entries.values() for sha in rows}


def project_pip_inventory(inventory, catalog, published_plans, indexes, frozen):
    """Construct an exact inventory for one explored assignment."""
    groups, candidates, artifacts = (catalog[field] for field in ('groups', 'candidates', 'artifacts'))
    selected = {key: candidates[key][index] for key, index in indexes.items()}
    edges = {key: set(choice['build_groups']) for key, choice in selected.items()}
    layers = _global_pip_levels(selected, edges)
    replaced = {_pip_plan_path(Path('.'), key).as_posix() for key in groups.keys() - frozen}
    files = {row['path']: row for row in inventory['files'] if row['path'] not in replaced}
    objects = dict(inventory['objects'])
    origins = dict(inventory['url_index'])
    provenance = _fixed_pip_provenance(inventory, groups, frozen)
    python = provenance['python']
    sources = provenance['python-source']
    generated = {}
    proven = {}
    for layer in layers:
        for key in layer:
            group, choice = groups[key], selected[key]
            if key in frozen and key in published_plans:
                proven[key] = hashlib.sha256(published_plans[key]).hexdigest()
                continue
            packages = choice.get('packages', [])
            name = _pip_plan_path(Path('.'), key).as_posix()
            error = choice['error'] if choice['status'] == 'optional-failed' else None
            plan = _pip_plan_fields(group['target'], group['requirements'], packages, constraints=group['constraints'],
                                    no_deps=group['no_deps'], preferred_versions=group.get('preferred_versions'),
                                    build_plans={child: proven[child] for child in edges[key]},
                                    native_inputs=catalog['native_inputs'], optional_failed=error,
                                    resolver_runtime=catalog['resolver_runtime'])
            previous = published_plans.get(key)
            if previous is not None and json.loads(previous) == plan:
                raw = previous
            else:
                raw = _planned_json(plan)
                generated[name] = plan
            proven[key] = hashlib.sha256(raw).hexdigest()
            files[name] = {'path': name, 'size': len(raw), 'sha256': proven[key]}
            for package in packages:
                sha, url = package['sha256'], package['url']
                artifact = artifacts[sha]
                path = f'objects/sha256/{sha[:2]}/{sha}'
                row = {'path': path, 'size': artifact['size'], 'sha256': sha}
                if objects.setdefault(sha, row) != row or files.setdefault(path, row) != row:
                    raise RuntimeError('selected Pip object differs from the sealed inventory')
                if origins.setdefault(url, sha) != sha:
                    raise RuntimeError('selected Pip URL differs from its sealed object')
                by_group = python if package['kind'] == 'wheel' else sources
                entries = by_group.setdefault(key, [])
                if sha not in entries:
                    entries.append(sha)
    retained = {sha for entries in provenance.values() for rows in entries.values() for sha in rows}
    retired = objects.keys() - retained
    for sha in retired:
        files.pop(objects[sha]['path'])
        del objects[sha]
    projected = {**inventory, 'objects': objects,
                 'url_index': {url: sha for url, sha in origins.items() if sha not in retired},
                 'provenance': {category: entries for category, entries in provenance.items() if entries},
                 'files': [row for name, row in sorted(files.items())
                           if not (name.startswith('downloads/') and row['sha256'] in retired)]}
    if 'integrity_checksums' in inventory:
        checksums = inventory['integrity_checksums']
        if any(sha not in inventory['objects'] for sha, _, _ in checksums):
            raise RuntimeError('checksum proof has no sealed object')
        projected['integrity_checksums'] = [row for row in checksums if row[0] in objects]
    if projected == inventory:
        return inventory, {}
    return projected, generated


def selected_pip_recipe_options(candidates, task_roots, indexes, proofs):
    """Bind only selected wheelhouses to the locked graph, not unbuilt alternatives."""
    if proofs.keys() != task_roots.keys():
        raise RuntimeError('selected recipe coverage differs')
    selected = {**dict.fromkeys(candidates, 0), **indexes}
    result = {}
    for task, roots in sorted(task_roots.items()):
        files = _pip_recipe_wheelhouse(candidates, roots, selected)
        if files is None or pip_assignment_identity(files) != proofs[task]:
            raise RuntimeError('selected recipe differs from discovered scope: ' + task)
        result[task] = {proofs[task]: files}
    return result


def verify_locked_pip_archives(root, inventory):
    """Validate the actual acquired metadata of selected wheels, never resolve again."""
    from gpt_trace_transport.local_templates import relative, safe
    verified = {}
    for receipt in inventory['files']:
        name = relative(receipt['path'])
        if name.parent != Path('metadata') or not name.match('pip-plan-*.json'):
            continue
        raw = safe(root / name, immutable=True).read_bytes()
        if len(raw) != receipt['size'] or hashlib.sha256(raw).hexdigest() != receipt['sha256']:
            raise RuntimeError('locked Pip plan changed: ' + str(name))
        plan = json.loads(raw)
        target = _coerce_target(plan['target'])
        for row in plan['packages']:
            sha = row['sha256']
            entry = inventory['objects'][sha]
            path = safe(root / relative(entry['path']), immutable=True)
            if path.stat().st_size != entry['size']:
                raise RuntimeError('locked Pip archive size differs: ' + row['filename'])
            if row['kind'] != 'wheel':
                continue
            identity = (sha, _target_fingerprint(target), row['name'], row['version'])
            if identity not in verified:
                requirements, extras = _wheel_core_metadata(path, expected_name=row['name'],
                                                            expected_version=row['version'], target=target)
                verified[identity] = (sorted(normalize_legacy_source_requirement(req) for req in requirements),
                                      sorted(set(extras)))
            if verified[identity] != (sorted(row['requirements']), sorted(set(row['provides_extra']))):
                raise RuntimeError('wheel metadata differs from locked plan: ' + row['filename'])


def verify_recipe_archives(catalog, archives):
    """Check archive metadata for exactly the artifacts used to prove recipes."""
    verified = {}
    for key, choices in sorted(catalog['candidates'].items()):
        target = _coerce_target(catalog['groups'][key]['target'])
        for choice in choices:
            for row in choice['packages']:
                sha = row['sha256']
                if row['kind'] != 'wheel' or sha not in archives:
                    continue
                identity = (sha, _target_fingerprint(target), row['name'], row['version'])
                if identity not in verified:
                    requirements, extras = _wheel_core_metadata(archives[sha], expected_name=row['name'],
                                                               expected_version=row['version'], target=target)
                    verified[identity] = (sorted(normalize_legacy_source_requirement(req) for req in requirements),
                                          sorted(set(extras)))
                if verified[identity] != (sorted(row['requirements']), sorted(set(row['provides_extra']))):
                    raise RuntimeError('wheel metadata differs from exploration: ' + row['filename'])


def acquire_pip_groups(pool, groups):
    """Discover closure graphs and necessary source metadata, without acquiring recipe wheels."""
    ordered = dict(sorted(groups.items()))
    if not ordered:
        if getattr(pool, 'operation_id', None) is not None:
            _write_pip_exploration(pool, ordered, {}, {}, ())
        return
    closure_workers, metadata_workers = _pip_worker_controls()
    if (type(closure_workers) is not int or closure_workers < 1
            or type(metadata_workers) is not int or metadata_workers < 1):
        raise RuntimeError('invalid configured pip solver concurrency')
    workers = min(closure_workers, len(ordered))
    variants = _global_pip_policy()
    if _POOL_PROGRESS is None:
        print('[pool] verified Pip global planner: '+str(len(ordered))+
              ' initial closures, '+str(workers)+' Rust workers, '+str(metadata_workers)+
              ' metadata workers; plan-before-download', flush=True)
    cache = _native_solver_cache(pool)
    with _PriorityMetadataExecutor(metadata_workers) as io_executor:
        with _bounded_lock(pool._state_lock):
            cache['metadata_executor'] = io_executor
            cache['metadata_speculative_submit'] = io_executor.submit_speculative
            cache['metadata_promote'] = io_executor.promote
            cache['metadata_prefetch'] = _metadata_prefetch_width(workers, metadata_workers)
            cache['prefetch_controller'] = _ResolverActivity(metadata_workers)
        try:
            planned = {}
            edges = {}
            frontier = ordered
            all_groups = dict(ordered)
            def run(key, group, *, phase, choice=None, preference=None):
                if _POOL_PROGRESS is not None:
                    _POOL_PROGRESS.closure_activity(1)
                try:
                    return acquire_pip_group(pool, key, group, phase=phase,
                                             selection=choice, preferences_override=preference)
                finally:
                    if _POOL_PROGRESS is not None:
                        _POOL_PROGRESS.closure_activity(-1)
            def batch(inputs, *, phase, stage, before, total, details,
                      choices=None, preferences=None):
                _pool_progress(stage, before, total, 'closures', details)
                completed = {}
                failures = []
                observations = {}
                required_native = set()
                with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(workers, len(inputs)),
                        thread_name_prefix='verified-pip-'+phase) as executor:
                    futures = {executor.submit(run, key, all_groups[key], phase=phase,
                                               choice=(choices or {}).get(key),
                                               preference=(preferences or {}).get(key)):key
                               for key in sorted(inputs)}
                    for future in _bounded_completed(futures):
                        key = futures[future]
                        try:
                            completed[key] = _shared_future_result(future)
                            _pool_progress(stage, before + len(completed), total,
                                           'closures', details)
                        except _native_guest_module().NativeGuestRequired as demand:
                            _persist_native_observation(pool, 'pip:' + phase + ':' + key, demand, observations, required_native)
                        except BaseException as exc:
                            failures.append((key,exc))
                            for other in futures:
                                if not other.done():other.cancel()
                if failures:
                    key, exc = min(failures, key=lambda row:row[0])
                    raise RuntimeError('verified pip '+phase+' closure '+key+' failed: '+str(exc)) from exc
                if observations:
                    raise _native_guest_module().NativeGuestRequired(observations, optional=observations.keys() - required_native)
                return completed

            checkpoint = _pip_plan_checkpoint(pool, ordered)
            resumed = _read_global_pip_checkpoint(pool, ordered, checkpoint)
            if resumed is not None:
                planned, all_groups, edges = resumed
                frontier = {}
            while frontier:
                baseline = batch(frontier, phase='plan', stage='Pip planning',
                                 before=len(planned), total=len(all_groups),
                                 details='verified Rust metadata')
                completed_sources = batch(
                    frontier, phase='sources', stage='Pip source evidence',
                    before=len(planned), total=len(all_groups),
                    details='baseline source archives and PEP 517 metadata', choices=baseline)
                for key in sorted(frontier):
                    planned[key] = completed_sources[key]
                next_frontier = {}
                for key in sorted(frontier):
                    edges[key] = set(_pip_build_groups(key, all_groups, planned[key], next_frontier))
                frontier = next_frontier
            _global_pip_levels(all_groups, edges)
            if getattr(pool, 'operation_id', None) is not None:
                write_new(checkpoint, json.dumps({'schema': 4, 'operation_id': pool.operation_id,
                    'native_inputs': getattr(pool, 'native_inputs', None), 'initial': ordered,
                    'planned': planned}, sort_keys=True, separators=(',', ':')))
            candidates = _discover_pip_alternatives(all_groups, planned, edges, batch, variants)
            deferred = {key: choices[0] for key, choices in candidates.items()
                        if not _pip_plan_path(pool.stage, key).is_file()}
            pool._metadata_only_pip = deferred
            if getattr(pool, 'operation_id', None) is not None:
                _write_pip_exploration(pool, ordered, all_groups, candidates, planned, deferred=deferred)
            if _POOL_PROGRESS is not None:
                _POOL_PROGRESS.finish()
        finally:
            with _bounded_lock(pool._state_lock):
                for key in ('metadata_executor','metadata_speculative_submit','metadata_promote',
                            'metadata_prefetch','prefetch_controller'):
                    cache.pop(key,None)


def npm_lock_urls(lock, label, *, workspace_checker=None):
    """Extract trusted registry tarballs from npm lockfile v1/v2/v3."""
    urls={}
    packages=lock.get('packages')
    dependencies=lock.get('dependencies')
    if isinstance(packages,dict) and packages:
        records=list(packages.values())
    elif isinstance(dependencies,dict):
        records=[];pending=[dependencies];seen=set()
        while pending:
            nested=pending.pop()
            if id(nested) in seen:raise RuntimeError('cyclic npm dependency tree: '+label)
            seen.add(id(nested))
            if not isinstance(nested,dict):raise RuntimeError('invalid npm dependencies: '+label)
            for name in sorted(nested):
                record=nested[name]
                if not isinstance(record,dict):raise RuntimeError('invalid npm dependency record: '+label)
                records.append(record)
                if 'dependencies' in record:pending.append(record['dependencies'])
    else:
        raise RuntimeError('npm lockfile has no package records: '+label)
    for item in records:
        if not isinstance(item,dict) or not item.get('resolved'):
            continue
        url=item['resolved'];integ=item.get('integrity')
        if item.get('link') is True:
            if workspace_checker is None:
                raise RuntimeError('unexpected npm workspace link: '+label)
            workspace_checker(url)
            continue
        if (not isinstance(url,str) or not url.startswith('https://registry.npmjs.org/')
                or not isinstance(integ,str) or not integ):
            raise RuntimeError('npm package has no trusted registry source/SRI: '+label)
        if url in urls and urls[url] != integ:
            raise RuntimeError('conflicting npm lockfile integrity for '+url)
        urls[url]=integ
    return urls


def _npm_cli_metadata():
    """Fetch immutable-version npm registry metadata; never use the moving `latest` tag."""
    npm_version = _pinned_npm_version()
    metadata_url='https://registry.npmjs.org/npm/'+npm_version
    raw=_read_https(metadata_url,timeout=90,limit=4*1024*1024,
                    user_agent='gpt-trace-dependency-pool/3',expected_host='registry.npmjs.org')
    try:info=json.loads(raw)
    except ValueError as exc:raise RuntimeError('invalid npm CLI metadata') from exc
    if info.get('version')!=npm_version:
        raise RuntimeError('npm registry returned unexpected CLI version')
    engine=(info.get('engines') or {}).get('node')
    if not isinstance(engine,str) or not engine.strip():
        raise RuntimeError('pinned npm CLI has no Node engine compatibility metadata')
    dist=info.get('dist') or {};tarball,sri=dist.get('tarball'),dist.get('integrity')
    if (not isinstance(tarball,str) or
            not tarball.startswith('https://registry.npmjs.org/npm/-/npm-'+npm_version)):
        raise RuntimeError('untrusted npm CLI archive')
    if not isinstance(sri,str) or not sri:raise RuntimeError('npm CLI lacks SRI')
    return {'version':npm_version,'engine':engine,'url':tarball,'integrity':sri}


def npm_cli_artifact(pool, category, identity):
    """Acquire the one pinned npm CLI tarball and register per-use provenance."""
    metadata_path=pool.stage/'metadata'/'npm-cli.json'
    if metadata_path.exists():
        try:meta=json.loads(metadata_path.read_bytes())
        except ValueError as exc:raise RuntimeError('invalid retained npm CLI metadata') from exc
        if (meta.get('version')!=_pinned_npm_version() or not isinstance(meta.get('url'),str)
                or not isinstance(meta.get('integrity'),str)):
            raise RuntimeError('retained npm CLI metadata does not match pin')
    else:
        meta=_npm_cli_metadata()
    sha=pool.download(meta['url'],category,identity,sri=meta['integrity'])
    if metadata_path.exists():
        if meta.get('sha256')!=sha:raise RuntimeError('retained npm CLI CAS identity changed')
    else:
        meta={**meta,'sha256':sha}
        write_new(metadata_path,json.dumps(meta,sort_keys=True))
    return sha,meta


def _semver_tuple(value):
    match=re.fullmatch(r'v?(\d+)(?:\.(\d+))?(?:\.(\d+))?',str(value).strip())
    if not match:raise ValueError('invalid semantic version: '+str(value))
    return tuple(int(part or 0) for part in match.groups())


def _node_engine_allows(version, expression):
    """Evaluate the finite npm engine range forms used by immutable npm metadata."""
    current=_semver_tuple(version)
    def atom(token):
        token=token.strip()
        if not token:return True
        wildcard=re.fullmatch(r'(?:v)?(\d+)(?:\.(\d+))?(?:\.(x|X|\*))?',token)
        if wildcard and wildcard.group(3) in ('x','X','*'):
            prefix=tuple(int(part) for part in wildcard.groups()[:2] if part is not None)
            return current[:len(prefix)]==prefix
        if token in ('*','x','X'):return True
        caret=token.startswith('^');tilde=token.startswith('~') and not token.startswith('~=')
        if caret or tilde:
            base=_semver_tuple(token[1:]);lower=current>=base
            if caret:
                major,minor,patch=base
                upper=((major+1,0,0) if major else (0,minor+1,0) if minor else (0,0,patch+1))
            else:
                raw=token[1:].lstrip('v').split('.')
                upper=((base[0]+1,0,0) if len(raw)==1 else (base[0],base[1]+1,0))
            return lower and current<upper
        match=re.fullmatch(r'(>=|<=|>|<|==|=)?\s*(v?\d+(?:\.\d+){0,2})',token)
        if not match:raise ValueError('unsupported Node engine constraint: '+token)
        operator=match.group(1) or '=';expected=_semver_tuple(match.group(2))
        return {'>=':current>=expected,'<=':current<=expected,'>':current>expected,'<':current<expected,
                '=':current==expected,'==':current==expected}[operator]
    for disjunct in str(expression).split('||'):
        tokens=[token for token in re.split(r'\s+',disjunct.strip()) if token]
        try:
            if tokens and all(atom(token) for token in tokens):return True
        except ValueError:
            raise
    return False


def _run_pinned_npm(pool, args, *, cwd, env, timeout=1800):
    """Run the npm CLI recorded by verified Kali provenance."""
    import tarfile
    npm_version = _pinned_npm_version()
    sha,meta=npm_cli_artifact(pool,'npm-resolver-cli','npm-'+npm_version)
    archive_path=pool.objects/sha[:2]/sha
    node=shutil.which('node')
    if not node:raise RuntimeError('Node.js executable missing on fetch host')
    version_text=invoke([node,'--version'],capture=True).strip()
    try: compatible=_node_engine_allows(version_text,meta.get('engine'))
    except ValueError as exc:raise RuntimeError('unsupported pinned npm Node engine metadata') from exc
    if not compatible:
        raise RuntimeError('fetch-host Node.js does not satisfy pinned npm engine '+str(meta.get('engine')))
    with tempfile.TemporaryDirectory(prefix='swegym-npm-cli-') as temp:
        root=Path(temp)
        total=0
        with tarfile.open(archive_path,'r:*') as archive:
            for member in archive:
                rel=Path(member.name)
                if (rel.is_absolute() or '..' in rel.parts or '\\' in member.name
                        or member.issym() or member.islnk() or member.isdev()):
                    raise RuntimeError('unsafe entry in pinned npm CLI archive')
                if member.isfile():
                    total+=member.size
                    if member.size>16*1024*1024 or total>128*1024*1024:
                        raise RuntimeError('oversized pinned npm CLI archive')
            archive.extractall(root)
        cli=root/'package'/'bin'/'npm-cli.js'
        if cli.is_symlink() or not cli.is_file():raise RuntimeError('npm CLI archive lacks npm-cli.js')
        # npm rejects loading the same config path in two scopes, even when
        # that path is /dev/null. Distinct empty files also exclude host tokens.
        isolated = {key: value for key, value in env.items()
                    if key.lower() not in {'npm_config_userconfig', 'npm_config_globalconfig'}}
        for scope in ('user', 'global'):
            config = root / (scope + '.npmrc')
            write_new(config, b'')
            isolated['NPM_CONFIG_' + scope.upper() + 'CONFIG'] = str(config)
        return invoke([node,str(cli),*args],cwd=cwd,env=isolated,timeout=timeout)


def _sri_archive_plan(pool, ordered, phase, category, owner):
    groups = defaultdict(list)
    for url, sri in ordered:
        identity = tuple(sorted((algorithm,value.hex()) for algorithm,value in sri_parts(sri)))
        groups[identity].append((url,sri))
    aliases = {hashlib.sha256(url.encode()).hexdigest(): identity
               for identity, rows in groups.items() for url, _ in rows}
    _pool_progress(phase+' size discovery',0,len(groups),'archives')
    def measure(item):
        identity, rows = item
        for url, sri in rows:
            cached = pool.lookup_sri(sri_parts(sri))
            if cached is not None:
                return identity, {'size':pool.verify_object(cached),'cached':True,'retained_bytes':0}
            prior = pool.retained_urls.get(url)
            if prior is not None and pool.available(prior):
                candidate = pool.objects/prior[:2]/prior
                size = pool.verify_object(prior)
                try:
                    matched = verify_sri(candidate, sri)
                except RuntimeError:
                    pass
                else:
                    with _bounded_lock(pool._state_lock):
                        pool.by_url[url] = prior
                        for token in matched:
                            existing = pool.by_sri.setdefault(token, prior)
                            if existing != prior:
                                raise RuntimeError('conflicting retained SRI identity')
                    return identity, {'size':size,'cached':True,'retained_bytes':0}
            raw = pool.stage/'downloads'/hashlib.sha256(url.encode()).hexdigest()
            if raw.is_file():
                try:
                    matched=verify_sri(raw,sri)
                except RuntimeError:
                    continue
                sha=digest(raw)
                pool.put(raw,category,url if owner is None else owner,verified_sha=sha)
                with _bounded_lock(pool._state_lock):
                    pool.by_url[url]=sha
                    for token in matched:
                        previous=pool.by_sri.setdefault(token,sha)
                        if previous!=sha:
                            raise RuntimeError('conflicting retained SRI identity')
                return identity, {'size':raw.stat().st_size,'cached':True,'retained_bytes':0}
        url, _ = rows[0]
        size = _registry_archive_content_length(url)
        raw = pool.stage/'downloads'/hashlib.sha256(url.encode()).hexdigest()
        retained = raw.stat().st_size if raw.is_file() else 0
        if retained<0 or size is not None and retained>size:
            raise RuntimeError('invalid retained SRI archive length: '+url)
        return identity, {'size':size,'cached':False,'retained_bytes':retained}
    result = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(_acquisition_workers(),len(groups))) as executor:
        futures = [executor.submit(measure,item) for item in groups.items()]
        for future in _bounded_completed(futures):
            identity,row = _shared_future_result(future)
            result[identity]=row
            _pool_progress(phase+' size discovery',len(result),len(groups),'archives')
    return result,aliases


def _download_sri_closure(pool, urls, category, identity=None):
    """Acquire one immutable SRI URL set concurrently within the global I/O budget."""
    ordered=sorted(urls.items())
    if not ordered:return {}
    workers=min(_acquisition_workers(),len(ordered))
    phase = category.upper() + ' archives'
    if _POOL_PROGRESS is None:
        print(f'[pool] {category} closure: {len(ordered)} unique archives with {workers} workers',flush=True)
    _pool_progress(phase,0,len(ordered),'archives',f'{workers} workers')
    aliases = {}
    if _POOL_PROGRESS is not None:
        volume,aliases = _sri_archive_plan(pool,ordered,phase,category,identity)
        _begin_download_phase(pool,phase,volume,aliases=aliases,sha256=False)
    def transfer(url,sri):
        return url,pool.download(url,category,url if identity is None else identity,sri=sri)
    results={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers,
                                               thread_name_prefix=category) as executor:
        futures=[executor.submit(transfer,url,sri) for url,sri in ordered]
        try:
            for future in _bounded_completed(futures):
                url,sha=_shared_future_result(future);results[url]=sha
                if _POOL_PROGRESS is not None:
                    _POOL_PROGRESS.phase_artifact_verified(aliases[hashlib.sha256(url.encode()).hexdigest()],pool.verify_object(sha))
                _pool_progress(phase,len(results),len(ordered),'archives',f'{workers} workers')
        except BaseException:
            for future in futures:future.cancel()
            raise
    return results


def plan_sri_closure(pool, urls, category, identity=None):
    """Record registry identities without acquiring package bodies."""
    planned = getattr(pool, '_sri_requests', None)
    if planned is None:
        planned = pool._sri_requests = {}
    for url, integrity in sorted(urls.items()):
        endpoint = _validate_https_endpoint(url, 'registry.npmjs.org')
        checks = sri_parts(integrity)
        if not checks:
            raise RuntimeError('missing registry archive integrity')
        canonical_integrity = ' '.join(algorithm + '-' + base64.b64encode(value).decode('ascii')
                                       for algorithm, value in sorted(set(checks)))
        row = planned.setdefault(url, {'integrity': canonical_integrity, 'references': {}})
        if row['integrity'] != canonical_integrity:
            raise RuntimeError('conflicting registry archive integrity: ' + url)
        owners = row['references'].setdefault(category, [])
        owner = url if identity is None else identity
        if owner not in owners:
            owners.append(owner)
    return [{'url': url, 'integrity': planned[url]['integrity']} for url in sorted(urls)]


def sri_plan_identity(integrity):
    checks = sri_parts(integrity)
    if not checks:
        raise RuntimeError('missing locked SRI identity')
    canonical_integrity = ' '.join(algorithm + '-' + base64.b64encode(value).decode('ascii')
                                   for algorithm, value in sorted(set(checks)))
    if canonical_integrity != integrity:
        raise RuntimeError('noncanonical locked SRI identity')
    return hashlib.sha256(integrity.encode('ascii')).hexdigest()


def validate_sri_plan(plan):
    origins = set()
    for identity, row in plan.items():
        if (set(row) != {'integrity', 'size', 'sources'}
                or sri_plan_identity(row['integrity']) != identity
                or type(row['size']) is not int or row['size'] < 0
                or not isinstance(row['sources'], dict) or not row['sources']):
            raise RuntimeError('invalid locked SRI archive')
        for url, refs in row['sources'].items():
            _validate_https_endpoint(url, 'registry.npmjs.org')
            if url in origins or not refs:
                raise RuntimeError('duplicate or unreferenced SRI origin')
            origins.add(url)
            if any(not category.startswith('npm') or not isinstance(owners, list)
                   or not owners or len(owners) != len(set(owners))
                   or any(not isinstance(owner, str) or not owner for owner in owners)
                   for category, owners in refs.items()):
                raise RuntimeError('invalid locked SRI provenance')
    return plan


def seal_sri_discovery(pool):
    """Bind cached bytes and measure only missing registry blobs by range."""
    requests = getattr(pool, '_sri_requests', {})
    groups = {}
    for url, row in sorted(requests.items()):
        identity = sri_plan_identity(row['integrity'])
        group = groups.setdefault(identity, {'integrity': row['integrity'], 'sources': {}})
        group['sources'][url] = {key: sorted(owners) for key, owners in row['references'].items()}
    pending = {}
    for identity, row in sorted(groups.items()):
        checks = sri_parts(row['integrity'])
        sha = pool.lookup_sri(checks)
        if sha is not None:
            path = pool.objects / sha[:2] / sha
            size = pool.verify_object(sha)
            matched = verify_sri(path, row['integrity'])
            pool.sri_verified.update((sha, check) for check in matched)
            for url, refs in row['sources'].items():
                if pool.by_url.setdefault(url, sha) != sha:
                    raise RuntimeError('conflicting cached registry archive')
                for category, owners in refs.items():
                    for owner in owners:
                        pool.reference(sha, category, owner, size)
        else:
            url = min(row['sources'])
            size = _registry_archive_content_length(url)
            if type(size) is not int or size < 0:
                raise RuntimeError('registry archive lacks exact length: ' + url)
            pending[identity] = {**row, 'size': size}
    validate_sri_plan(pending)
    pool._planned_sri = pending
    write_new(pool.stage / 'metadata/npm-acquisition.json', _planned_json(pending))
    return pending


def acquire_sri_archives(plan, stage, satisfied, *, transfer):
    """Transfer only the authenticated SRI objects in the frozen manifest."""
    validate_sri_plan(plan)
    if not set(satisfied) <= plan.keys():
        raise RuntimeError('SRI satisfaction outside locked plan')
    for identity, row in sorted(plan.items()):
        if identity in satisfied:
            continue
        target = Path(stage) / 'sri' / identity
        target.parent.mkdir(mode=0o700, exist_ok=True)
        if target.parent.is_symlink() or target.is_symlink():
            raise RuntimeError('unsafe locked SRI path')
        if not target.exists():
            partial = target.with_suffix('.part')
            transfer(min(row['sources']), partial, sri=row['integrity'], limit=row['size'])
            if partial.stat().st_size != row['size']:
                raise RuntimeError('locked SRI archive size differs')
            verify_sri(partial, row['integrity'])
            os.rename(partial, target)
            _sync_directory(target.parent)
        if target.stat().st_size != row['size']:
            raise RuntimeError('retained SRI archive size differs')
        verify_sri(target, row['integrity'])


def project_sri_inventory(inventory, plan, resolved):
    """Derive canonical SHA-256 locations from verified SRI acquisition evidence."""
    validate_sri_plan(plan)
    if resolved.keys() != plan.keys():
        raise RuntimeError('incomplete locked SRI acquisition')
    objects = dict(inventory['objects'])
    files = {row['path']: row for row in inventory['files']}
    origins = dict(inventory['url_index'])
    provenance = {category: {key: list(shas) for key, shas in groups.items()}
                  for category, groups in inventory['provenance'].items()}
    checksums = {tuple(row) for row in inventory.get('integrity_checksums', ())}
    for identity, record in sorted(resolved.items()):
        row = plan[identity]
        sha = record['sha256']
        checks = {(algorithm, value.hex()) for algorithm, value in sri_parts(row['integrity'])}
        matched = {tuple(value) for value in record['checksums']}
        if (not SHA.fullmatch(sha) or record['size'] != row['size']
                or not matched or not matched <= checks):
            raise RuntimeError('SRI acquisition evidence differs from plan')
        path = f'objects/sha256/{sha[:2]}/{sha}'
        entry = {'path': path, 'size': row['size'], 'sha256': sha}
        if objects.setdefault(sha, entry) != entry or files.setdefault(path, entry) != entry:
            raise RuntimeError('conflicting canonical SRI object')
        checksums.update((sha, algorithm, value) for algorithm, value in matched if algorithm != 'sha256')
        for url, refs in row['sources'].items():
            if origins.setdefault(url, sha) != sha:
                raise RuntimeError('conflicting SRI acquisition origin')
            for category, owners in refs.items():
                for owner in owners:
                    values = provenance.setdefault(category, {}).setdefault(owner, [])
                    if sha not in values:
                        values.append(sha)
    return {**inventory, 'objects': objects, 'files': [row for _, row in sorted(files.items())],
            'url_index': origins, 'provenance': provenance,
            'integrity_checksums': [list(row) for row in sorted(checksums)]}


def npm_package_json_closure(pool, mirror, commit, repo_ref, identity):
    """Resolve pinned VCS package metadata with pinned npm; never run package scripts."""
    candidates=[]
    for package_path in git_files_named(mirror,commit,'package.json'):
        text=git_file(mirror,commit,package_path,required=True)
        try:value=json.loads(text)
        except ValueError as exc:raise RuntimeError('invalid VCS package.json: '+repo_ref+':'+package_path) from exc
        if any(value.get(table) for table in ('dependencies','devDependencies')):
            candidates.append((package_path,text,value))
    if len(candidates)!=1:
        raise RuntimeError('npm-backed VCS source must identify exactly one dependency package.json: '+repo_ref)
    package_path,package_text,package=candidates[0]
    for table in ('dependencies','devDependencies'):
        value=package.get(table,{})
        if value is not None and not isinstance(value,dict):
            raise RuntimeError('invalid npm dependency table in '+repo_ref)
        for name,spec in (value or {}).items():
            if not isinstance(name,str) or not isinstance(spec,str):
                raise RuntimeError('non-string npm dependency in '+repo_ref)
            if spec.startswith(('git','http:','https:','file:','link:','workspace:')):
                raise RuntimeError('non-registry npm dependency requires explicit pin: '+name)
    key=hashlib.sha256((repo_ref+'\0'+commit+'\0'+identity).encode()).hexdigest()[:20]
    work=pool.stage/'npm'/('resolve-'+key);work.mkdir()
    write_new(work/'package.json',json.dumps(package,sort_keys=True,indent=2)+'\n')
    cache=work/'cache';env=dict(os.environ)
    env.update({'npm_config_cache':str(cache),'npm_config_registry':'https://registry.npmjs.org/',
                'npm_config_audit':'false','npm_config_fund':'false','npm_config_ignore_scripts':'true'})
    _run_pinned_npm(pool,['install','--package-lock-only','--ignore-scripts','--no-audit','--no-fund',
                          '--registry=https://registry.npmjs.org/'],cwd=work,env=env,timeout=1800)
    if (work/'node_modules').exists():raise RuntimeError('npm resolver unexpectedly installed node_modules')
    lock_path=work/'package-lock.json'
    if lock_path.is_symlink() or not lock_path.is_file():raise RuntimeError('npm resolver produced no lockfile')
    lock=json.loads(lock_path.read_bytes());urls=npm_lock_urls(lock,repo_ref)
    if not urls:raise RuntimeError('npm resolver produced empty archive closure: '+repo_ref)
    artifacts=plan_sri_closure(pool,urls,'npm-vcs',identity)
    write_new(pool.stage/'metadata'/('npm-vcs-'+key+'.json'),json.dumps({
        'repo':repo_ref,'commit':commit,'identity':identity,
        'resolver_npm':_pinned_npm_version(),
        'package_path':package_path,'package_sha256':hashlib.sha256(package_text.encode()).hexdigest(),
        'lockfile':lock,'artifacts':artifacts},sort_keys=True))
    shutil.rmtree(work)
    return artifacts


def npm_global_bootstrap(pool):
    """Freeze the exact npm CLI used by the benchmark's global npm upgrade."""
    meta_path=pool.stage/'metadata/npm-cli.json'
    meta=json.loads(meta_path.read_bytes()) if meta_path.is_file() else _npm_cli_metadata()
    plan_sri_closure(pool,{meta['url']:meta['integrity']},'npm-global-cli','npm')
    write_new(pool.stage/'metadata/npm-global.json',_planned_json(
        {key:meta[key] for key in ('version','url','integrity')}))

def audit_inventory(pool,task_plan,envplan,gitplan,operation_id, *, contract_tasks=None,
                    conda_transactions=None,conda_lock_sha256=None):
    stage=pool.stage
    files=[];seen_inodes={}
    progress_path = _POOL_PROGRESS.progress_path if _POOL_PROGRESS is not None else None
    paths = [path for path in sorted(stage.rglob('*')) if path != progress_path]
    file_count = sum(path.is_file() for path in paths)
    _pool_progress('Verifying final pool inventory',0,file_count,'files')
    for path in paths:
        if path.is_symlink():
            raise RuntimeError('symlink in dependency pool: '+str(path))
        if not path.is_file():continue
        rel=path.relative_to(stage).as_posix()
        info=path.stat();identity=(info.st_dev,info.st_ino)
        if identity in seen_inodes:
            row={'path':rel,'size':info.st_size,'sha256':seen_inodes[identity]}
        else:
            row={'path':rel,'size':info.st_size,'sha256':digest(path)}
            seen_inodes[identity]=row['sha256']
        files.append(row)
        _pool_progress('Verifying final pool inventory',len(files),file_count,'files')

    file_digests={entry['path']:entry['sha256'] for entry in files}

    def reject(label,detail):
        pool.issue('inventory:'+label,detail)

    if not pool.links:reject('CAS','no acquired content-addressed objects')
    expected_tasks=len(contract_tasks) if contract_tasks is not None else len(task_plan)
    expected_envs=(len({task.get('env_hash') for task in contract_tasks.values()})
                   if contract_tasks is not None else len(envplan))
    expected_repos=(len({task.get('repo') for task in contract_tasks.values()})
                    if contract_tasks is not None else len(gitplan))
    if len(task_plan)!=expected_tasks or len(envplan)!=expected_envs or len(gitplan)!=expected_repos:
        reject('contract','dependency coverage does not match the pinned contract')
    for kind in ('conda','git','apt'):
        if not pool.provenance.get(kind) and not (kind == 'conda' and getattr(pool, '_planned_conda', {})) and not (kind == 'apt' and getattr(pool, '_planned_apt', {})):
            reject('provenance','no identified '+kind+' artifacts')
    for sha,row in pool.links.items():
        if not SHA.fullmatch(sha) or row.get('sha256')!=sha:
            reject('CAS','invalid object identity '+str(sha));continue
        expected='objects/sha256/'+sha[:2]+'/'+sha
        target=stage/expected
        if (row.get('path')!=expected or not target.is_file() or target.is_symlink()
                or type(row.get('size')) is not int or target.stat().st_size!=row['size']
                or file_digests.get(expected)!=sha):
            reject('CAS','missing/bad object '+sha)
    for category,groups_ in pool.provenance.items():
        for identity,digests in groups_.items():
            if not isinstance(digests,list) or not digests:
                reject(category,'empty artifact provenance '+identity);continue
            for sha in digests:
                if sha not in pool.links:reject(category,'unregistered artifact '+sha)

    if contract_tasks is not None and set(task_plan)!=set(contract_tasks):
        reject('tasks','missing or extra task identity')

    validated_pip = set()
    def validate_pip(logical,key,*,optional):
        try:
            metadata = _pip_plan_path(stage, key)
            if not metadata.exists() and not metadata.is_symlink():
                choice = getattr(pool, '_metadata_only_pip', {}).get(key)
                if choice is None or choice['status'] not in ('planned', 'reused', 'optional-failed'):
                    raise ValueError('missing discovered pip closure')
                if choice['status'] == 'optional-failed' and not optional:
                    raise ValueError('failure marker on required closure')
                return
            if metadata.is_symlink() or not metadata.is_file():
                raise ValueError('missing or unsafe pip closure')
            closure=json.loads(metadata.read_bytes())
            if closure.get('artifact_model')!=PIP_ARTIFACT_MODEL:
                raise ValueError('pip closure does not use the global content-addressed artifact model')
            if closure.get('plan_schema') != PIP_PLAN_SCHEMA or not isinstance(closure.get('target'), dict):
                raise ValueError('pip closure lacks target-environment resolution identity')
            failed=closure.get('optional_failed')
            if failed:
                if not optional or not isinstance(failed,str):
                    raise ValueError('failure marker on required closure')
                return
            dependencies = _read_pip_plan_tree(stage, key, native_inputs=getattr(pool, 'native_inputs', None))
            for completed in dependencies.values():
                for artifact in completed['packages']:
                    if artifact['sha256'] not in pool.links:
                        raise ValueError('unregistered build/runtime artifact ' + artifact['sha256'])
            validated_pip.update(dependencies)
            for artifact in closure.get('files',[]):
                if artifact.get('sha256') not in pool.links:
                    raise ValueError('unregistered wheel '+str(artifact))
            for artifact in closure.get('source_archives',[]):
                if artifact.get('sha256') not in pool.links:
                    raise ValueError('unregistered source '+str(artifact))
        except (OSError,ValueError,TypeError,KeyError) as exc:
            reject(logical,'invalid pip closure '+key+': '+str(exc))

    for logical,plan in task_plan.items():
        if contract_tasks is not None and logical in contract_tasks:
            expected=contract_tasks[logical]
            if (plan.get('repo')!=expected['repo'] or plan.get('base_commit')!=expected['base_commit']
                    or plan.get('env_hash')!=expected['env_hash']):
                reject(logical,'task identity diverges from pinned contract')
        repo,commit,env=plan.get('repo'),plan.get('base_commit'),plan.get('env_hash')
        if (repo not in gitplan or commit not in gitplan[repo].get('commits',[])
                or env not in envplan or plan.get('python')!=envplan[env]):
            reject(logical,'unresolved repo/commit/Conda environment')
        primary=plan.get('pip_plan')
        if primary is not None and primary not in plan.get('pip_steps',[]):
            reject(logical,'primary pip closure is not referenced by pip_steps')
        for key in plan.get('pip_steps',[]):validate_pip(logical,key,optional=False)
        for key in plan.get('environment_pip_steps',[]):
            validate_pip(logical,key,optional=False)
        for key in plan.get('pip_optional_steps',[]):validate_pip(logical,key,optional=True)
        for key in plan.get('pip_build_steps',[]):validate_pip(logical,key,optional=False)
        for key in plan.get('vcs_pip_steps',[]):validate_pip(logical,key,optional=True)

    # The template builder consumes every retained plan, including closures
    # discovered by local/VCS build hooks that have no direct task pip step.
    for metadata in sorted((stage/'metadata').glob('pip-plan-*.json')):
        key = metadata.name[len('pip-plan-'):-len('.json')]
        if key not in validated_pip:
            validate_pip('retained-plan', key, optional=True)

    if conda_transactions is None:
        conda_transactions={env:['env-'+env] for env in envplan}
    if set(conda_transactions)!=set(envplan):
        reject('Conda','transaction plan does not cover all environments')
    conda_keys=[]
    for env in envplan:
        keys=conda_transactions.get(env)
        if not isinstance(keys,list) or not keys or keys[-1]!='env-'+env:
            reject(env,'invalid Conda transaction sequence');continue
        conda_keys.extend(keys)
    for key in dict.fromkeys(conda_keys):
        metadata=stage/'metadata'/('conda-'+key+'.json')
        if not metadata.is_file():
            reject(key,'missing Conda solution');continue
        try:
            solution=json.loads(metadata.read_bytes())
            if not isinstance(solution,list) or not solution:
                raise ValueError('empty Conda package list')
            for artifact in solution:
                if (artifact.get('sha256') not in pool.links and artifact.get('sha256') not in getattr(pool, '_planned_conda', {})) or not artifact.get('url'):
                    raise ValueError('Conda archive not acquired')
        except (ValueError,TypeError,AttributeError) as exc:
            reject(key,'invalid Conda solution: '+str(exc))
    for logical,plan in task_plan.items():
        if not plan.get('environment_pip_steps'):continue
        env=plan.get('env_hash');keys=conda_transactions.get(env) or []
        if not keys:
            reject(logical,'environment pip phase has no base Conda transaction');continue
        try:
            base=json.loads((stage/'metadata'/('conda-'+keys[0]+'.json')).read_bytes())
            actual=conda_solution_full_python(base)
            expected_target=_locked_target(
                {'artifacts':{row['sha256']:row for row in base},
                 'environments':{env:{'transactions':[{'key':keys[0],'python':'.'.join(actual.split('.')[:2]),
                                                       'packages':[row['sha256'] for row in base]}]}}},
                env,keys[0])
            if (plan.get('environment_pip_python')!=actual
                    or plan.get('environment_pip_target')!=expected_target.as_dict()):
                raise ValueError('environment pip target does not match base Conda transaction')
        except (OSError,ValueError,TypeError,RuntimeError) as exc:
            reject(logical,'invalid environment pip phase: '+str(exc))

    apt_path=stage/'metadata'/'apt-closure.json'
    apt={}
    try:
        apt=json.loads(apt_path.read_bytes())
        if not apt.get('requested') or not apt.get('resolved'):
            raise ValueError('empty APT package resolution')
        if 'native_discovery' in apt:
            discovery = apt['native_discovery']
            providers = discovery['providers']
            if discovery.get('scope') == 'target-native-observations':
                requests = _native_requirement_paths(discovery['candidate_paths'])
                unavailable = _native_requirement_paths(discovery.get('unavailable', {}))
                if (discovery.get('schema') != 2 or set(providers) & set(unavailable)
                        or set(providers) | set(unavailable) != set(requests)
                        or any(requests.get(key) != paths for key, paths in unavailable.items())
                        or (unavailable and (not discovery.get('contents_indexes')
                            or unavailable != getattr(pool, 'native_unavailable', {})))
                        or sorted(providers) != discovery['missing']
                        or any(row.get('observed_paths') != requests[key] or not set(row['paths']) <= set(requests[key])
                               for key, row in providers.items())):
                    raise ValueError('incomplete target native provider plan')
            elif (not discovery.get('rounds') or discovery['rounds'][-1]['unresolved'] or
                    any(row.get('final_missing') != [] for row in discovery['interpreters'].values()) or
                    set(providers) != set(discovery['missing']) or
                    {header for row in discovery['interpreters'].values() for header in row['missing']} != set(providers)):
                raise ValueError('incomplete native header provider closure')
            import runpy
            adapter = Path(__file__).resolve().parents[1]/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
            private_records = runpy.run_path(str(adapter/'os_packages.py'))['_private_library_records']
            private_manifest = {'artifacts': {row['sha256']: row for row in apt['resolved']}, 'native_headers': providers}
            list(private_records(private_manifest))
            isolated = {key for row in apt['resolved'] for key in row.get('private_libraries', {})}
            if isolated != {key for key, row in providers.items() if row.get('placement') == 'isolated'}:
                raise ValueError('private ELF archive coverage differs from provider plan')
            resolved = {(item['package'], item['sha256']) for item in apt['resolved']}
            if any((row['package'], row['archive_sha256']) not in resolved or row['package'] not in apt['requested']
                   or not row['paths'] or set(row['paths']) != set(row['archive_entries'])
                   for row in providers.values()):
                raise ValueError('native header provider absent from signed archive plan')
        for item in apt['resolved']:
            if (item.get('sha256') not in pool.links and item.get('sha256') not in getattr(pool, '_planned_apt', {}) or not item.get('package')
                    or not item.get('version') or item.get('architecture') not in ('all',_target_debian_architecture())):
                raise ValueError('incomplete/bad APT archive metadata')
    except (OSError,ValueError,TypeError,AttributeError,KeyError) as exc:
        reject('APT','missing/bad signed Kali closure: '+str(exc))

    # `apt-get upgrade` in upstream setup is deliberately not replayed against
    # the immutable Golden. Make the suppression explicit and contract-checked
    # rather than silently pretending an empty-status APT solve covers upgrades.
    try:
        policy=json.loads((stage/'metadata'/'apt-policy.json').read_bytes())
        flagged={logical for logical,plan in task_plan.items() if plan.get('apt_upgrade_suppressed') is True}
        expected=set()
        if contract_tasks is not None:
            for logical,task in contract_tasks.items():
                _,upgrades=apt_recipe_operations(task.get('repo_script_list',[]))
                if upgrades:expected.add(logical)
        if (policy.get('schema')!=1 or policy.get('upgrade_policy')!='suppress-on-frozen-golden'
                or set(policy.get('suppressed_tasks',[]))!=flagged
                or (contract_tasks is not None and flagged!=expected)):
            raise ValueError('APT upgrade suppression does not match pinned recipes')
        if 'upstream_base_packages' in policy:
            roots = set(policy['upstream_base_packages']) | set(policy['recipe_packages'])
            if roots != set(policy['requested_install_packages']) or (roots | {row['package'] for row in apt['native_discovery']['providers'].values()}) != set(apt['requested']):
                raise ValueError('APT closure differs from declared and native roots')
    except (OSError,ValueError,TypeError,KeyError) as exc:
        reject('APT-policy','missing/bad frozen-Golden upgrade policy: '+str(exc))

    frozen_path=stage/'metadata'/'vcs-frozen.json'
    try:
        frozen=json.loads(frozen_path.read_bytes())
        if not isinstance(frozen,dict):
            raise ValueError('VCS manifest is not a mapping')
        for ref,commit in frozen.items():
            if not isinstance(ref,str) or not isinstance(commit,str) or not COMMIT.fullmatch(commit):
                raise ValueError('invalid frozen VCS entry')
        for logical,plan in task_plan.items():
            for ref in plan.get('vcs',[]):
                if ref not in frozen:
                    reject(logical,'VCS source not frozen: '+ref)
    except (OSError,ValueError,TypeError) as exc:
        reject('VCS','missing/bad VCS pin manifest: '+str(exc))

    try:
        optional_failures=json.loads((stage/'metadata'/'vcs-optional-failures.json').read_bytes())
        required_refs={ref for plan in task_plan.values() for ref in plan.get('vcs',[])}
        optional_refs={ref for plan in task_plan.values() for ref in plan.get('optional_vcs',[])}
        if not isinstance(optional_failures,dict):
            raise ValueError('optional VCS failures are not a mapping')
        if any(ref in required_refs or ref not in optional_refs for ref in optional_failures):
            raise ValueError('required/unknown VCS source marked optional')
    except (OSError,ValueError,TypeError) as exc:
        reject('VCS-optional','bad optional VCS failure manifest: '+str(exc))

    try:
        npm_required=json.loads((stage/'metadata'/'vcs-npm-required.json').read_bytes())
        if not isinstance(npm_required,list) or not all(isinstance(ref,str) for ref in npm_required):
            raise ValueError('VCS npm requirement manifest is invalid')
        acquired=set((pool.provenance.get('npm-vcs') or {}).keys())
        acquired.update(owner for row in getattr(pool, '_planned_sri', {}).values()
                        for refs in row['sources'].values() for owner in refs.get('npm-vcs', ()))
        for ref in npm_required:
            if ref not in acquired:reject('npm-vcs','JavaScript build closure missing for '+ref)
    except (OSError,ValueError,TypeError) as exc:
        reject('npm-vcs','missing/bad VCS npm requirement manifest: '+str(exc))

    issues=sorted(set(pool.issues))
    for url, sha in pool.by_url.items():
        if not isinstance(url,str) or not SHA.fullmatch(sha) or sha not in pool.links:
            reject('URL-index','unregistered URL-to-CAS artifact')
    issues=sorted(set(pool.issues))
    if progress_path is not None:
        _pool_progress('Exploration inventory complete' if not issues else 'Exploration inventory rejected',force=True)
        # The broker verifies this file like every other pool entry. Freeze it
        # before hashing; further console messages must not rewrite the inode.
        _POOL_PROGRESS.progress_path = None
        files.append({'path':progress_path.relative_to(stage).as_posix(),
                      'size':progress_path.stat().st_size,'sha256':digest(progress_path)})
    summary={'schema':2,'kind':'download-only-pool','complete':not issues,
             'operation_id':operation_id,'tasks':len(task_plan),'repos':len(gitplan),
             'conda_recipes':len(envplan),'python_versions':list(PYTHONS),
             'files':files,'issues':issues,'objects':pool.links,
             'integrity_checksums': [[sha, algorithm, value.hex()]
                                     for sha, (algorithm, value) in sorted(pool.sri_verified)
                                     if sha in pool.links and algorithm != 'sha256'],
             'url_index':dict(sorted(pool.by_url.items())),
             'provenance':pool.provenance,'task_plan':task_plan,
             'environment_plan':envplan,'conda_transactions':conda_transactions,
             'conda_lock_sha256':conda_lock_sha256,'git_plan':gitplan}
    write_new(stage/'inventory.json',json.dumps(summary,sort_keys=True,indent=2)+'\n')
    print('[pool] objects=',len(pool.links),'files=',len(files),'issues=',len(issues),flush=True)
    if issues:raise RuntimeError('incomplete dependency closure: '+issues[0]+
                                 '; inspect inventory.json; a later explicit fetch can reuse verified artifacts')
    return summary


def _fetch_download_budget(repo_root, network_rx_baseline):
    transport = repo_root / 'shared/gpt_trace_transport/local_templates.py'
    spec = importlib.util.spec_from_file_location('fetch_budget_policy', transport)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with (repo_root / 'config/preparation.toml').open('rb') as stream:
        limit = module.fetch_download_limit(tomllib.load(stream)['acquisition'])
    def received_bytes():
        return module.namespace_rx_delta(network_rx_baseline,
                        module.namespace_rx_bytes(Path('/proc/net/dev').read_text()))
    def check_budget(remaining):
        received = received_bytes()
        if received + remaining > limit:
            print('[pool] planned archive download exceeds fetch budget: %.3f GiB received + '
                  '%.3f GiB remaining > %.3f GiB limit' %
                  (received / 1024**3, remaining / 1024**3, limit / 1024**3),
                  file=sys.stderr, flush=True)
            raise SystemExit(module.FETCH_BUDGET_EXIT_CODE)
    check_budget.received_bytes = received_bytes
    return check_budget


def _write_apt_policy(stage, base, direct, suppressed):
    write_new(stage/'metadata'/'apt-policy.json', json.dumps({
        'schema': 1, 'upgrade_policy': 'suppress-on-frozen-golden',
        'suppressed_tasks': sorted(suppressed), 'requested_install_packages': sorted(base | direct),
        'upstream_base_packages': sorted(base), 'recipe_packages': sorted(direct)}, sort_keys=True, indent=2)+'\n')


def _restore_explored_apt(pool, donor, evidence):
    """Reuse a signed APT transaction with identical acquisition inputs."""
    inventory = json.loads((donor / 'inventory.json').read_bytes())
    if inventory['operation_id'] != pool.operation_id or inventory.get('complete') is not True:
        return False
    files = {row['path']: row for row in inventory['files']}
    identity_name = 'metadata/apt-exploration-inputs.json'
    if identity_name not in files:
        return False

    def metadata(name):
        path = donor / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('unsafe sealed APT exploration evidence: ' + name)
        raw = path.read_bytes()
        if len(raw) != files[name]['size'] or hashlib.sha256(raw).hexdigest() != files[name]['sha256']:
            raise RuntimeError('sealed APT exploration evidence changed: ' + name)
        return raw

    if json.loads(metadata(identity_name)) != evidence:
        return False
    closure_name = 'metadata/apt-closure.json'
    plan_name = 'metadata/apt-acquisition.json'
    if plan_name not in files:
        return False
    planned_raw = metadata(plan_name)
    planned = json.loads(planned_raw)
    closure_raw = metadata(closure_name)
    closure = json.loads(closure_raw)
    expected = {row['sha256'] for row in closure['resolved']}
    observed = set()
    for name, row in files.items():
        relative = Path(name)
        if relative.parent not in (Path('apt/archives'), Path('apt/isolated')) or relative.suffix != '.deb':
            continue
        sha = row['sha256']
        cas = pool.objects / sha[:2] / sha
        if sha not in expected or pool.verify_object(sha) != row['size']:
            raise RuntimeError('sealed APT archive differs from transaction')
        destination = pool.stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        with _registered_operation('restore verified APT archive'):
            pool.link_verified_object(sha, destination)
        observed.add(sha)
    if not observed <= expected or not set(planned) <= expected or observed | set(planned) != expected:
        raise RuntimeError('sealed APT transaction lacks its archive identities')
    pool._planned_apt = planned
    write_new(pool.stage / plan_name, planned_raw)
    apt_shas = set()
    for identity, hashes in inventory['provenance']['apt'].items():
        for sha in hashes:
            pool.reference(sha, 'apt', identity, pool.verify_object(sha))
            apt_shas.add(sha)
    pool.by_url.update({url: sha for url, sha in inventory['url_index'].items() if sha in apt_shas})
    write_new(pool.stage / closure_name, closure_raw)
    return True


def main(argv=None):
    global _POOL_PROGRESS, _OPERATION_EVENT_FD, _NATIVE_STAGE
    p=argparse.ArgumentParser()
    p.add_argument('--repo-root',required=True,type=Path)
    p.add_argument('--stage',required=True,type=Path)
    p.add_argument('--operation-id',required=True)
    p.add_argument('--operation-events-fd', required=True, type=int)
    p.add_argument('--reuse-from',type=Path)
    p.add_argument('--reuse-sealed-from', type=Path)
    p.add_argument('--reuse-apt-from',type=Path,action='append',default=[])
    p.add_argument('--reuse-signed-metadata-from',type=Path,action='append',default=[])
    p.add_argument('--network-rx-baseline',required=True,type=json.loads)
    args=p.parse_args(argv)
    if os.geteuid()==0:raise RuntimeError('refusing privileged fetch account')
    if not SHA.fullmatch(args.operation_id):raise RuntimeError('invalid operation ID')
    if args.operation_events_fd <= 2 or not stat.S_ISFIFO(os.fstat(args.operation_events_fd).st_mode):
        raise RuntimeError('acquisition requires a private operation event channel')
    import faulthandler
    faulthandler.register(signal.SIGUSR1, file=sys.stderr, all_threads=True)
    _OPERATION_EVENT_FD = args.operation_events_fd
    os.set_inheritable(_OPERATION_EVENT_FD, False)
    os.set_blocking(_OPERATION_EVENT_FD, False)
    if (args.stage.is_symlink() or not args.stage.is_dir()
            or args.stage.stat().st_uid != os.geteuid() or args.stage.stat().st_mode & 0o077
            or set(path.name for path in args.stage.iterdir()) - {'objects', 'git', 'git-extra', 'retained-urls.json', 'STAGING'}
            or (args.stage/'STAGING').is_symlink() or not (args.stage/'STAGING').is_file()
            or (args.stage/'STAGING').read_bytes() != b'Uncommitted, verified-resumable dependency acquisition.\n'
            or not os.environ.get('GPT_TRACE_NATIVE_GUEST_AGENT')):
        raise RuntimeError('missing broker-admitted native metadata guest stage')
    repo_root=args.repo_root.resolve(strict=True)
    request_file = repo_root/'native-requests.json'
    if request_file.is_symlink() or not request_file.is_file() or request_file.stat().st_uid != 0 or request_file.stat().st_mode & 0o222:
        raise RuntimeError('unsealed native requirement input')
    request_batch = json.loads(request_file.read_bytes())
    if set(request_batch) != {'requirements', 'optional'}:
        raise RuntimeError('invalid sealed native lookup batch')
    request_batch = _native_request_batch(**request_batch)
    native_requests = request_batch['requirements']
    native_optional = request_batch['optional']
    adapter=repo_root/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    pins=json.loads((adapter/'pins.json').read_bytes())
    if digest(adapter/'contract.json')!=pins['contract_sha256']:
        raise RuntimeError('pinned SWE-Gym Lite contract changed')
    contract=json.loads((adapter/'contract.json').read_bytes())
    conda_lock,conda_lock_sha256=load_conda_lock(adapter,pins,contract)
    # Validate the sealed execution-host target identity before creating a stage
    # or issuing any network request. Missing provenance can never waste a full
    # Conda/Git acquisition again.
    golden_target=_golden_target()
    _pinned_npm_version()
    tasks=contract['tasks'];environments=contract['environments']
    if not tasks or not environments or not {r['repo'] for r in tasks.values()}:
        raise RuntimeError('unexpected SWE-Gym Lite coverage')
    stage=args.stage
    _NATIVE_STAGE=stage
    apt_reuse_sources = tuple(sorted(set(args.reuse_apt_from)))
    signed_metadata_sources = tuple(sorted(set(args.reuse_signed_metadata_from)))
    for retained in (*apt_reuse_sources, *signed_metadata_sources):
        if (retained == stage or retained.parent != stage.parent or retained.is_symlink()
                or not retained.is_dir() or (retained/'STAGING').is_symlink()
                or not (retained/'STAGING').is_file()):
            raise RuntimeError('invalid retained APT acquisition stage')
    for name in ('git','git-extra','conda','wheels','metadata','downloads','npm','apt','objects'):
        (stage/name).mkdir(exist_ok=True)
    budget = _fetch_download_budget(repo_root,args.network_rx_baseline)
    _POOL_PROGRESS = _PoolProgress(
        progress_path=stage/'metadata'/'fetch-progress.json', operation_id=args.operation_id,
        rx_counter=budget.received_bytes)
    _pool_progress('Verified recovery')
    verified=set()
    if args.reuse_from is not None:
        verified=salvage_verified_stage(args.reuse_from,stage,conda_artifacts=_conda_abi_module().historical_artifacts(conda_lock), reuse_plans=False)
    knowledge = Path(os.environ['GPT_TRACE_ACQUISITION_KNOWLEDGE'])
    if knowledge != stage.parent/'knowledge' or knowledge.is_symlink() or not knowledge.is_dir():
        raise RuntimeError('invalid broker-admitted acquisition knowledge')
    for subdirectory in ('apt', 'objects'):
        directory = knowledge / subdirectory
        if (directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid != os.geteuid()
                or directory.stat().st_mode & 0o077):
            raise RuntimeError('invalid broker-admitted acquisition cache')
    pool=Pool(stage, sealed_links=os.environ['GPT_TRACE_SEALED_CAS_LINKS'],
              knowledge_objects=knowledge/'objects'/'sha256')
    pool.knowledge_objects.mkdir(exist_ok=True)
    pool.apt_knowledge = knowledge/'apt'
    retained_urls = stage/'retained-urls.json'
    if retained_urls.exists():
        hints = json.loads(retained_urls.read_bytes())
        if not isinstance(hints, dict) or any(not isinstance(url, str) or not isinstance(sha, str)
                or not SHA.fullmatch(sha) for url, sha in hints.items()):
            raise RuntimeError('invalid retained artifact URL index')
        pool.retained_urls = hints
        retained_urls.unlink()
    pool.operation_id = args.operation_id
    pool.resume_from = args.reuse_from
    pool.checkpoint_sources = tuple(dict.fromkeys(path for path in (
        args.reuse_from, args.reuse_sealed_from, *reversed(apt_reuse_sources)) if path is not None))
    pool.apt_metadata_sources = tuple(dict.fromkeys((*pool.checkpoint_sources, *signed_metadata_sources)))
    if args.reuse_sealed_from is not None:
        sealed = args.reuse_sealed_from
        if (sealed.parent != stage.parent or sealed == stage or sealed.is_symlink()
                or not sealed.is_dir() or sealed.stat().st_uid != 0 or sealed.stat().st_mode & 0o222):
            raise RuntimeError('invalid broker-admitted exploration donor')
        verified.update(json.loads((sealed / 'inventory.json').read_bytes())['objects'])
    pool.apt_reuse_sources = apt_reuse_sources
    pool.download_budget = budget
    pool.conda_lock=conda_lock
    pool.native_guest = _native_guest_module().NativeGuestClient(
        os.environ['GPT_TRACE_NATIVE_GUEST_AGENT'], repo_root,
        int(os.environ['GPT_TRACE_NATIVE_GUEST_UID']), int(os.environ['GPT_TRACE_NATIVE_GUEST_GID']),
        os.environ['GPT_TRACE_NATIVE_GUEST_LOCAL'], limit=_operation_timeout(),
        cadence=_conda_progress_interval(), operation=_registered_operation)
    pool.verified_objects.update(verified)
    grouped=defaultdict(set)
    for task in tasks.values():grouped[task['repo']].add(task['base_commit'])
    git_checkpoint = Path('metadata/git-version-refs.json')
    source_stage = args.reuse_from if args.reuse_from is not None else args.reuse_sealed_from
    git_inputs = {repo: sorted(commits) for repo, commits in sorted(grouped.items())}
    retained_refs = None
    if source_stage is not None:
        checkpoint = source_stage / git_checkpoint
        if checkpoint.is_symlink() or not checkpoint.resolve().is_relative_to(source_stage.resolve()):
            raise RuntimeError('unsafe retained Git version checkpoint')
        if checkpoint.is_file():
            frozen = json.loads(checkpoint.read_bytes())
            if frozen['inputs'] == git_inputs:
                retained_refs = frozen['refs']
        elif source_stage == args.reuse_sealed_from:
            published = json.loads((source_stage / 'inventory.json').read_bytes())['git_plan']
            if {repo: row['commits'] for repo, row in published.items()} == git_inputs:
                retained_refs = {repo: row['version_refs'] for repo, row in published.items()}
    mirrors, version_refs = _acquire_git_mirrors(
        stage, grouped, label='git', freeze_version_refs=True, retained_refs=retained_refs)
    write_new(stage / git_checkpoint, json.dumps({'inputs': git_inputs, 'refs': version_refs}, sort_keys=True))
    gitplan={repo:{'commits':sorted(commits),'submodules':{},
                   'version_refs':version_refs[repo]}
             for repo,commits in sorted(grouped.items())}
    submodule_commits=defaultdict(set)
    inspected=0
    total_commits=sum(len(commits) for commits in grouped.values())
    _pool_progress('Inspecting Git submodules',0,total_commits,'commits')
    for repo,commits in sorted(grouped.items()):
        for commit in sorted(commits):
            # Preserve exact gitlinks generically. Scan locally first, then fetch
            # each independent submodule repository once with all pinned commits.
            for path,subrepo,sha in read_submodules(mirrors[repo],commit):
                previous=gitplan[repo]['submodules'].setdefault(path,{'repo':subrepo,'commits':[]})
                if previous.get('repo')!=subrepo:
                    raise RuntimeError('submodule path changes repository identity: '+repo+':'+path)
                if sha not in previous['commits']:previous['commits'].append(sha)
                submodule_commits[subrepo].add(sha)
            inspected+=1
            _pool_progress('Inspecting Git submodules',inspected,total_commits,'commits')
    _acquire_git_mirrors(stage,submodule_commits,label='git-extra')
    _acquire_nested_submodules(stage, gitplan)
    # Git files must not be linked to CAS while Git may still mutate refs.
    envplan={};requirements_by_env=defaultdict(set);vcs=set()
    vcs_by_env=defaultdict(set);environment_pip_phases=set()
    # The historical lock supplies transaction keys and recipe minors, not the
    # exact interpreter that will survive Conda ABI exploration.
    conda_transaction_plan={env:[item['key'] for item in row['transactions']]
                            for env,row in conda_lock['environments'].items()}
    _pool_progress('Conda recipe analysis',0,len(environments),'environments')
    for i,(env,entry) in enumerate(sorted(environments.items()),1):
        script=entry['original_script']
        version=python_version(script);envplan[env]=version
        locked=conda_lock['environments'][env]
        if locked['transactions'][-1]['python']!=version:
            raise RuntimeError('locked final Python differs from environment recipe: '+env)
        content=conda_yaml(script)
        pips=[]
        _pool_progress('Conda recipe analysis',i,len(environments),'environments')
        if content:
            _,pips=conda_pip_split(content)
            # The official upstream Dask recipe removes the pip section before
            # Conda sees it. Do not fetch packages from instructions it deletes.
            if any("sed -i '/- pip:/,/^ *-/d' environment.yml" in command
                   for command in script):
                pips=[]
            if conda_expected_transaction_keys(env,script)!=conda_transaction_plan[env]:
                raise RuntimeError('locked Conda transaction shape differs: '+env)
            if pips:
                environment_pip_phases.add(env)
        else:
            direct=conda_direct_specs(script)
            if not direct:
                raise RuntimeError('environment has neither YAML nor direct Conda create: '+env)
            if conda_transaction_plan[env]!=['env-'+env]:
                raise RuntimeError('direct Conda environment has unexpected locked transactions: '+env)
        for dep in pips:
            if not dep or dep.startswith('#'):continue
            if vcs_reference(dep):
                canonical=vcs_reference(dep)
                vcs.add(canonical)
                vcs_by_env[env].add(canonical)
            else:requirements_by_env[env].add(dep)
    # Trusted, pinned upstream spec table contains the evaluator prelude only.
    constants_file=adapter/'upstream'/'constants.py'
    if digest(constants_file)!=pins['upstream_files']['constants.py']:
        raise RuntimeError('untrusted evaluator setup constants')
    spec=importlib.util.spec_from_file_location('swe_gym_fetch_specs',constants_file)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    specs_table=module.MAP_REPO_VERSION_TO_SPECS
    task_plan={};groups={};apt_requested=set();apt_upgrade_tasks=set()
    # One immutable Git read cache for this acquisition attempt; results from
    # independent tasks are merged only by the main thread in logical task order.
    ordered_tasks=sorted(tasks.items())
    static_workers=min(_acquisition_workers(),len(ordered_tasks))
    source_cache=_StaticGitReadCache(static_workers)
    def static_task_inputs(item):
        logical,task=item
        own_issues=[]
        repo=task['repo'];commit=task['base_commit'];mirror=mirrors[repo]
        commands=list(task['repo_script_list'])
        spec=specs_table[repo.lower()][task['version']]
        # Installation-relevant evaluator commands are public pinned spec data;
        # no patch, oracle, test command or private evaluator material is exported.
        commands.extend(spec.get('eval_commands',[]))
        for package in spec.get('pip_packages',[]):commands.append('pip install '+shlex.quote(package))
        get_file = lambda path,required=False: transformed_source(
            repo, path, source_cache.read(mirror,commit,path,required=required), commands)
        for command in list(commands):
            for match in re.finditer(r'(?<![\w-])make\s+(init|install)\b',command):
                try:
                    makefile=get_file('Makefile',required=True)
                    commands.extend(make_commands(makefile,match.group(1)))
                except (ValueError,RuntimeError) as exc:own_issues.append(f'{logical}: {exc}')
        apt_requested=set();apt_upgrade_tasks=set()
        try:
            packages,upgrades=apt_recipe_operations(commands)
            apt_requested.update(packages)
            if upgrades:apt_upgrade_tasks.add(logical)
        except RuntimeError as exc:
            own_issues.append(f'{logical}: {exc}')
        for command in commands:
            if re.search(r'\b(?:curl|wget)\b\s+https?://',command):
                own_issues.append(logical+': shell download needs explicit pinned hash: '+command[:90])
        return logical, (commands, apt_requested, apt_upgrade_tasks, own_issues)

    def analyze_static_task(item, native_metadata=None):
        logical,task=item
        task_plan={};groups={};vcs=set()
        commands, apt_requested, apt_upgrade_tasks, input_issues = task_inputs[logical]
        own_issues=list(input_issues)
        def issue(where,description):
            own_issues.append(f'{where}: {description}')
        repo=task['repo'];commit=task['base_commit'];mirror=mirrors[repo]
        version=envplan[task['env_hash']]
        get_file = lambda path,required=False: transformed_source(
            repo, path, source_cache.read(mirror,commit,path,required=required), commands)
        env_hash=task['env_hash'];task_target=final_target_by_env[env_hash]
        env_pip_target=environment_pip_target.get(env_hash,task_target)
        env_requirements=set(requirements_by_env[env_hash]);env_vcs=set(vcs_by_env[env_hash])
        reqs=set();vcs_task=set();vcs_optional=set()
        needs_native=False
        def native_project_metadata():
            nonlocal needs_native
            needs_native=True
            if native_metadata is None:
                # The static pass only records an exact native-metadata request.
                # No interpreter, backend or closure may run in this phase.
                return set(),set()
            if logical not in native_metadata:
                raise RuntimeError('native metadata result missing for '+logical)
            dependencies,remote,_=native_metadata[logical]
            return set(dependencies),set(remote)
        explicit,reqfiles,_external,problems,extras,constraint_files,native_steps=pip_commands(commands, native_actions=True)
        steps = [step for step in native_steps if step['action'] == 'install']
        inline_constraints = set()
        for command in commands:
            if 'PIP_CONSTRAINT' in command:
                inline_constraints.update(re.findall(
                    r"echo\s+['\"]([A-Za-z0-9_.-]+[<>=!~][^'\"]+)['\"]\s*>", command))
        for problem in problems:issue(logical,problem)
        # Project metadata is read at the pinned commit and after the recipe's
        # explicitly supported textual transformations.
        static_build_roots = None
        if any(step['local_project'] for step in steps):
            declarative = _declarative_local_metadata(get_file, task_target, extras, commands)
            if declarative is None:
                reqs, vcs_task = native_project_metadata()
            else:
                reqs, vcs_task, static_build_roots = declarative
        else:
            raw=get_file('pyproject.toml')
            if raw:
                try:
                    dep,git,problem=static_project(raw,extra_groups=extras)
                    reqs.update(dep);vcs_task.update(git)
                    dynamic={issue for issue in problem if issue.startswith('dynamic PEP621 ')}
                    if dynamic:
                        native_deps,native_vcs=native_project_metadata()
                        reqs.update(native_deps);vcs_task.update(native_vcs)
                    for ptext in problem:
                        if ptext not in dynamic:issue(logical,ptext)
                except (ValueError,TypeError) as exc:issue(logical,'invalid pyproject.toml: '+str(exc))
            cfg_deps,cfg_problems=setup_cfg_static(get_file('setup.cfg'),extras=extras)
            reqs.update(cfg_deps)
            for ptext in cfg_problems:issue(logical,ptext)
            setup=get_file('setup.py')
            setup_deps=set();setup_remote=set();setup_problems=[]
            for setup_argv in setup_script_invocations(commands):
                deps,remote,problems=setup_requirements_from_sources(
                    setup,get_file,extras=extras,python_version=task_target.python_full_version,
                    setup_argv=setup_argv)
                setup_deps.update(deps);setup_remote.update(remote);setup_problems.extend(problems)
            reqs.update(setup_deps);vcs_task.update(setup_remote)
            if setup_problems:
                native_deps,native_vcs=native_project_metadata()
                reqs.update(native_deps)
                vcs_task.update(native_vcs)

        task_steps=[];environment_steps=[];optional_steps=[];optional_skips=[]
        native_pip_actions=[]
        def register(req, constraints, name, *, no_deps=False, optional=False,
                     resolver_target=None, bucket='task', preferred_versions=None):
            if not req:return None
            selected_target=_coerce_target(resolver_target or task_target)
            preferred=_canonical_pip_preferences(preferred_versions)
            key=pip_group_key(selected_target,req,constraints,no_deps,preferred_versions=preferred)
            group=groups.setdefault(key,{'target':selected_target.as_dict(),'requirements':sorted(req),
                                          'constraints':sorted(constraints),'preferred_versions':preferred,'no_deps':no_deps,
                                          'required':not optional,'tasks':[],'steps':[]})
            if not optional:group['required']=True
            if logical not in group['tasks']:group['tasks'].append(logical)
            group['steps'].append(name)
            if optional:optional_steps.append(key)
            elif bucket=='environment':environment_steps.append(key)
            else:task_steps.append(key)
            return key

        build_steps = set(native_metadata[logical][2]) if native_metadata and logical in native_metadata else set()
        if static_build_roots:
            build_key = pip_group_key(task_target, static_build_roots)
            build_steps.add(build_key)
            groups.setdefault(build_key, {
                'target': task_target.as_dict(),
                'requirements': list(static_build_roots),
                'constraints': [], 'preferred_versions': {}, 'no_deps': False,
                'required': True, 'tasks': [],
                'steps': ['declared PEP 517 build-system']})

        # `pip:` entries embedded in environment.yml execute during the base
        # Conda transaction, not after a later Python override.
        register(env_requirements,set(),'conda-environment-pip',
                 resolver_target=env_pip_target,bucket='environment')

        # Sequential commands can replace earlier installed versions.
        # Retain earlier exact installs only as task-local ordering preferences;
        # imposing them as constraints produces false UNSAT on transitive deps.
        historical_pins = {}
        for step in native_steps:
            if step['action'] == 'uninstall':
                native_pip_actions.append(step)
                for name in step['names']:
                    historical_pins.pop(_normalized_package_name(name), None)
                continue
            if step['action'] == 'legacy-project':
                if not step['optional']:
                    native_pip_actions.append({'action': 'legacy-project'})
                continue
            dependencies=set(step['requirements']);step_constraints=set(inline_constraints)
            step_vcs=set(step['vcs']);skip=False
            for filename in sorted(step['files']):
                try:
                    source=get_file(filename,required=not step['optional'])
                    if source is None and step['optional']:
                        optional_skips.append(step['command']+' [missing '+filename+']')
                        skip=True;break
                    a,b,c=parse_requirements(source,filename,get_file)
                    dependencies.update(a);step_vcs.update(b);step_constraints.update(c)
                except (ValueError,RuntimeError) as exc:
                    if step['optional']:
                        optional_skips.append(step['command']+' ['+str(exc)+']')
                        skip=True;break
                    issue(logical,str(exc))
            if skip: continue
            for filename in sorted(step['constraints']):
                try:
                    source=get_file(filename,required=not step['optional'])
                    if source is None and step['optional']:
                        optional_skips.append(step['command']+' [missing '+filename+']')
                        skip=True;break
                    a,b,c=parse_requirements(source,filename,get_file,constraint=True)
                    if a or b:raise RuntimeError('constraints incorrectly contain install targets')
                    step_constraints.update(c)
                except (ValueError,RuntimeError) as exc:
                    if step['optional']:
                        optional_skips.append(step['command']+' ['+str(exc)+']')
                        skip=True;break
                    issue(logical,str(exc))
            if skip: continue
            (vcs_optional if step['optional'] else vcs_task).update(step_vcs)
            # Local editable/develop is a separate installation against the
            # static package metadata. Remote VCS input is fetched separately.
            if step['local_project']:
                if not step['no_deps']:
                    dependencies.update(reqs)
            # The actual task installs these sequentially. Resolve an identical
            # Python target with only task-local previously pinned distributions.
            upgrade = any(token in ('-U', '--upgrade')
                          for token in shlex.split(step['command']))
            inherited = _historical_pip_preferences(
                historical_pins, dependencies, step_constraints, task_target,
                upgrade=upgrade)
            preferred = {}
            for package, pinned in sorted(inherited.items()):
                specifiers = tuple(_packaging_symbols()[0](pinned).specifier)
                if len(specifiers) != 1 or specifiers[0].operator != '==':
                    raise RuntimeError('invalid historical pip preference')
                preferred[package] = [specifiers[0].version]
            key=register(dependencies,step_constraints,step['command'],
                         no_deps=step['no_deps'],optional=step['optional'],preferred_versions=preferred)
            if key is not None and not step['optional']:
                native_pip_actions.append({'action': 'install', 'group': key,
                    'options': step['options'],
                    'mode': 'project-dependencies' if step['local_project'] else 'registry'})
            if not step['optional']:
                # The explicit new installation overrides any previous exact
                # pin for the same project; optional failures cannot establish
                # installed state for subsequent required steps.
                present = _historical_exact_pip_pins(dependencies,task_target)
                if upgrade:
                    names={_normalized_package_name(
                        _packaging_symbols()[0](normalize_legacy_source_requirement(row)).name)
                        for row in dependencies}
                    for name in names:historical_pins.pop(name,None)
                historical_pins.update(present)

        for command in commands:
            for match in re.finditer(r'\bpipx\s+install\s+([\w.-]+)',command):
                # pipx creates its application venv from Kali's system Python,
                # not from the active historical Conda testbed interpreter.
                register({match.group(1)},set(),'pipx-application',
                         resolver_target=golden_target)
            if re.search(r'\bpdm\s+add\s+pre-commit',command):
                register({'pre-commit'},set(),'pdm-add')

        primary=register(reqs,set(),'declarative-project-metadata')
        # Only an actual legacy installation can consume this metadata as an
        # ordered dependency request. The catalogue's synthetic closure alone
        # cannot establish that any package was installed.
        native_pip_actions = [
            {'action': 'install', 'group': primary, 'options': [], 'mode': 'legacy-project-dependencies'}
            if action['action'] == 'legacy-project' else action
            for action in native_pip_actions if action['action'] != 'legacy-project' or primary is not None]
        normalized_vcs={vcs_reference(item) or item for item in vcs_task}
        normalized_env_vcs={vcs_reference(item) or item for item in env_vcs}
        normalized_optional={vcs_reference(item) or item for item in vcs_optional}
        required_vcs=normalized_vcs|normalized_env_vcs
        vcs_targets={}
        def add_vcs_target(ref,target):
            serialized=_coerce_target(target).as_dict();fingerprint=_target_fingerprint(target)
            vcs_targets.setdefault(ref,{})[fingerprint]=serialized
        for ref in sorted(normalized_vcs):add_vcs_target(ref,task_target)
        for ref in sorted(normalized_env_vcs):add_vcs_target(ref,env_pip_target)
        for ref in sorted(normalized_optional):add_vcs_target(ref,task_target)
        task_plan[logical]={'repo':repo,'base_commit':commit,'env_hash':task['env_hash'],
                            'python':version,'target':task_target.as_dict(),
                            'environment_pip_python':env_pip_target.python_full_version,
                            'environment_pip_target':env_pip_target.as_dict(),
                            'pip_plan':primary,'pip_steps':task_steps,
                            'native_pip_actions':native_pip_actions,
                            'environment_pip_steps':environment_steps,
                            'pip_build_steps':sorted(build_steps),
                            'vcs_pip_steps':[],
                            'pip_optional_steps':optional_steps,
                            'pip_optional_skips':optional_skips,
                            'vcs':sorted(required_vcs),
                            'optional_vcs':sorted(normalized_optional),
                            'vcs_targets':{ref:[values[key] for key in sorted(values)] for ref,values in sorted(vcs_targets.items())},
                            # Frozen Golden policy: official blanket upgrades are
                            # suppressed during eventual offline replay. Explicit
                            # apt-get install packages are still acquired below.
                            'apt_upgrade_suppressed':logical in apt_upgrade_tasks}
        vcs.update(required_vcs);vcs.update(normalized_optional)
        request=(task_target,mirror,commit,commands,extras) if needs_native else None
        return (logical,task_plan[logical],groups,apt_requested,
                apt_upgrade_tasks,vcs,own_issues,request)

    # Expand the exact recipe commands once and derive the target-independent
    # APT policy before materializing any interpreter.
    _pool_progress('Static APT recipe analysis',0,len(ordered_tasks),'recipes')
    with _static_task_completions(ordered_tasks, static_workers, static_task_inputs,
                                  stage='Static APT recipe analysis') as results:
        task_inputs=dict(results)
    static_issues=sorted({issue for row in task_inputs.values() for issue in row[3]})
    if static_issues:
        write_new(stage/'metadata'/'static-errors.json',json.dumps(static_issues,indent=2))
        for issue in static_issues:
            print('[pool] static issue: '+issue,file=sys.stderr,flush=True)
        raise RuntimeError('static APT recipe analysis rejected: '
                           +str(len(static_issues))+' issue(s); first: '+static_issues[0])

    # APT roots are independent of dynamic Python metadata. Resolve and install
    # them before any package backend is executed in the target.
    base_roots, environment_roots = _declared_apt_roots(adapter, pins, environments)
    direct_roots = environment_roots | {name for row in task_inputs.values() for name in row[1]}
    early_roots = base_roots | direct_roots
    early_suppressed = {task for row in task_inputs.values() for task in row[2]}
    _write_apt_policy(stage, base_roots, direct_roots, early_suppressed)
    apt_inputs = {'native_requests': native_requests, 'native_optional': native_optional, 'declared': sorted(early_roots),
                  'base_roots': sorted(base_roots - direct_roots),
                  'status_sha256': digest(repo_root / 'golden-dpkg-status')}
    _pool_progress('Signed Kali APT resolution', details=f'{len(early_roots)} declared packages')
    if args.reuse_sealed_from is None or not _restore_explored_apt(pool, args.reuse_sealed_from, apt_inputs):
        apt_closure(pool, early_roots, native_requests=native_requests, native_optional=native_optional, base_roots=base_roots-direct_roots, discovery=True)
    write_new(stage / 'metadata/apt-exploration-inputs.json', json.dumps(apt_inputs, sort_keys=True))
    closure = json.loads((stage/'metadata/apt-closure.json').read_bytes())
    pool.native_unavailable = _native_requirement_paths(closure.get('native_discovery', {}).get('unavailable', {}))
    if (not pool.native_unavailable.keys() <= set(native_optional)
            or any(native_requests.get(key) != paths for key, paths in pool.native_unavailable.items())):
        raise RuntimeError('signed APT lookup rejected a mandatory requirement')
    pool._metadata_apt_closure = closure
    runtime = _native_pool_runtime(pool)
    conda_lock = pool.conda_lock = _explore_conda_abi(pool, conda_lock_sha256, closure, environments, runtime)
    transaction_targets = _target_environment_module().locked_conda_targets(conda_lock,base_target=golden_target)
    base_target_by_env={};final_target_by_env={}
    for env,row in conda_lock['environments'].items():
        base_target_by_env[env]=transaction_targets[row['transactions'][0]['key']]
        final_target_by_env[env]=transaction_targets[row['transactions'][-1]['key']]
    environment_pip_target={env:base_target_by_env[env] for env in environment_pip_phases}
    # Static marker evaluation, wheel tags and checkpoint identities must use
    # the selected interpreter, including its exact patch version and archive.
    def analyze_certified_task(item):
        env=item[1]['env_hash']
        final=final_target_by_env[env]
        return _explore_static_task(pool, item, analyze_static_task,
                                    targets=(final, environment_pip_target.get(env,final)))
    _pool_progress('Static task analysis',0,len(ordered_tasks),'recipes')
    with _static_task_completions(ordered_tasks, static_workers, analyze_certified_task) as results:
        static_results=list(results)
    static_issues=sorted({issue for result in static_results for issue in result[6]})
    if static_issues:
        write_new(stage/'metadata'/'static-errors.json',json.dumps(static_issues,indent=2))
        for issue in static_issues:
            print('[pool] static issue: '+issue,file=sys.stderr,flush=True)
        raise RuntimeError('static dependency analysis rejected before Pip resolution: '
                           +str(len(static_issues))+' issue(s); first: '+static_issues[0])
    pool.native_inputs = _metadata_apt_inputs(pool, closure, [golden_target, *transaction_targets.values()])
    for retained in pool.checkpoint_sources:
        salvage_pip_plans(retained, stage, verified, native_inputs=pool.native_inputs, available=pool.available)
    requests={result[0]:result[7] for result in static_results if result[7] is not None}
    native_metadata={}
    observations = {}
    required_native = set()
    if requests:
        _pool_progress('Native project metadata',0,len(requests),'projects')
        def resolve_native(item):
            logical,(target,mirror,commit,commands,extras)=item
            build_steps = set()
            requirements,remote=_static_native_local_metadata(
                pool,target,mirror,commit,commands,extras,task_id=logical,
                defer_build_closures=True,build_roots=build_steps)
            return logical,(requirements,remote,build_steps)
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(static_workers,len(requests)),
                thread_name_prefix='native-project-metadata') as executor:
            pending={executor.submit(resolve_native,item):item[0]
                     for item in sorted(requests.items())}
            for future in _bounded_completed(pending):
                try:
                    logical, value = _shared_future_result(future)
                except _native_guest_module().NativeGuestRequired as demand:
                    _persist_native_observation(pool, 'project:' + pending[future], demand, observations, required_native)
                    continue
                native_metadata[logical] = value
                _pool_progress('Native project metadata',len(native_metadata),
                               len(requests),'projects')

    ready_tasks = [item for item in ordered_tasks if item[0] not in requests or item[0] in native_metadata]
    _pool_progress('Dependency plan assembly', 0, len(ready_tasks), 'recipes')
    static_by_task = {result[0]: result for result in static_results}
    with _static_task_completions(
            ready_tasks,static_workers,
            lambda item: (analyze_static_task(item, native_metadata) if item[0] in requests else static_by_task[item[0]]),
            stage='Dependency plan assembly') as results:
        for result in results:
            _merge_static_task_result(result,task_plan,groups,apt_requested,
                                      apt_upgrade_tasks,vcs,pool.issues)
    _merge_deferred_build_groups(pool,groups)

    # Reject known-invalid pinned metadata BEFORE costly pip / VCS / npm / APT downloads.
    if pool.issues:
        static_issues=sorted(set(pool.issues))
        write_new(stage/'metadata'/'static-errors.json', json.dumps(static_issues, indent=2))
        for issue in static_issues:
            print('[pool] static issue: '+issue,file=sys.stderr,flush=True)
        raise RuntimeError('static dependency closure rejected before network resolution: '
                           +str(len(static_issues))+' issue(s); first: '+static_issues[0])
    if (not apt_requested | environment_roots <= direct_roots or not apt_upgrade_tasks <= early_suppressed
            or not observations and (apt_requested | environment_roots != direct_roots
                                     or apt_upgrade_tasks != early_suppressed)):
        raise RuntimeError('native metadata changed the authenticated static APT policy')
    # Pin VCS inputs, resolve metadata from pyproject/setup.cfg/setup.py, and
    # propagate nested VCS references only to tasks that depend on them.
    vcs_frozen={};vcs_optional_failures={};vcs_npm_required=set();vcs_groups=defaultdict(set)
    vcs_required_tasks=defaultdict(set);vcs_optional_tasks=defaultdict(set)
    for logical,plan in task_plan.items():
        for value in plan['vcs']:vcs_required_tasks[value].add(logical)
        for value in plan.get('optional_vcs',[]):vcs_optional_tasks[value].add(logical)
    pending=set(vcs)
    visited_vcs=0
    _pool_progress('VCS dependency resolution',0,None,'sources visited',
                   f'{len(pending)} initially queued')
    while pending:
        if len(vcs_frozen) + len(pending) > MAX_VCS_CLOSURE:
            raise RuntimeError('VCS closure exceeds the audited finite bound')
        value=sorted(pending)[0];pending.remove(value)
        visited_vcs+=1
        _pool_progress('VCS dependency resolution',visited_vcs,None,'sources visited',
                       f'{len(pending)} queued')
        if value in vcs_frozen:continue
        required=bool(vcs_required_tasks[value])
        def vcs_failure(detail):
            if required:
                raise RuntimeError('required VCS closure failed for '+value+': '+detail)
            vcs_optional_failures[value]=detail
        canonical=vcs_reference(value)
        if canonical is None:
            vcs_failure('unrecognized Git reference');continue
        raw=canonical.removeprefix('git+').split('#',1)[0]
        parsed=urllib.parse.urlsplit(raw)
        repo_ref=parsed.path.strip('/')
        pinned=None
        if '@' in repo_ref:repo_ref,pinned=repo_ref.rsplit('@',1)
        repo_ref=repo_ref.removesuffix('.git')
        if parsed.scheme!='https' or parsed.hostname!='github.com' or not REPO.fullmatch(repo_ref):
            vcs_failure('unsupported source');continue
        reference_id = hashlib.sha256(json.dumps([pool.operation_id, value]).encode()).hexdigest()
        pin_checkpoint = Path('metadata/vcs-pins') / (reference_id + '.json')
        previous_pin = _native_checkpoint(pool, pin_checkpoint)
        if previous_pin is not None:
            if (previous_pin['source'] != value or not COMMIT.fullmatch(previous_pin['commit'])
                    or pinned is not None and not previous_pin['commit'].startswith(pinned)):
                raise RuntimeError('retained VCS pin differs from source ' + value)
            pinned = previous_pin['commit']
        if pinned and not COMMIT.fullmatch(pinned):
            if not re.fullmatch(r'[a-f0-9]{7,39}',pinned):
                vcs_failure('unresolved Git ref');continue
            api='https://api.github.com/repos/'+repo_ref+'/commits/'+pinned
            try:
                response=json.loads(_read_https(api,timeout=60,limit=1048576,
                    user_agent='gpt-trace-dependency-pool/2',expected_host='api.github.com'))
                resolved=response.get('sha')
                if not isinstance(resolved,str) or not COMMIT.fullmatch(resolved) or not resolved.startswith(pinned):
                    raise ValueError('GitHub returned a different commit identity')
                pinned=resolved
            except (OSError,ValueError) as exc:
                vcs_failure('unable to freeze abbreviated Git reference: '+str(exc));continue
        if not pinned:
            try:
                ref=invoke(['git','ls-remote','https://github.com/'+repo_ref+'.git','HEAD'],capture=True)
            except (RuntimeError,subprocess.CalledProcessError) as exc:
                vcs_failure('HEAD lookup failed: '+str(exc));continue
            match=re.fullmatch(r'([a-f0-9]{40})\s+HEAD\s*',ref)
            if not match:
                vcs_failure('HEAD could not be frozen');continue
            pinned=match.group(1)
        try:
            folder=ensure_commit(stage,repo_ref,pinned,label='git-extra')
            if not (stage / pin_checkpoint).is_file():
                write_new(stage / pin_checkpoint, json.dumps({'source': value, 'commit': pinned}, sort_keys=True))
            required_dependants=set(vcs_required_tasks[value])
            optional_dependants=set(vcs_optional_tasks[value])
            def ref_targets(logical,ref):
                plan=task_plan[logical]
                rows=plan.get('vcs_targets',{}).get(ref) or [plan['target']]
                result={}
                for row in rows:
                    target=_coerce_target(row);result[_target_fingerprint(target)]=target
                return result
            relevant={}
            for logical in required_dependants|optional_dependants:
                relevant.update(ref_targets(logical,value))
            if not relevant:
                raise RuntimeError('VCS source has no target interpreter identity')
            deps_by_target={};nested_by_target={}
            blocked = False
            for fingerprint,target in sorted(relevant.items()):
                build_steps = set()
                try:
                    deps, nested = _native_local_metadata(pool, target, folder, pinned, [], (), defer_build_closures=True, build_roots=build_steps)
                except _native_guest_module().NativeGuestRequired as demand:
                    _persist_native_observation(pool, 'vcs:' + value + ':' + fingerprint, demand, observations, required_native)
                    blocked = True
                    continue
                deps_by_target[fingerprint]=(target,deps,build_steps)
                nested_by_target[fingerprint]=(target,nested)
            if blocked:
                continue
            vcs_frozen[value]=pinned
            for fingerprint,(target,nested) in nested_by_target.items():
                for remote in nested:
                    normalized=vcs_reference(remote)
                    if normalized is None:raise RuntimeError('invalid nested VCS reference: '+remote)
                    for logical in required_dependants:
                        if fingerprint not in ref_targets(logical,value):continue
                        vcs_required_tasks[normalized].add(logical)
                        plan=task_plan[logical]
                        if normalized not in plan['vcs']:plan['vcs']=sorted([*plan['vcs'],normalized])
                        rows=plan.setdefault('vcs_targets',{}).setdefault(normalized,[])
                        if target.as_dict() not in rows:rows.append(target.as_dict())
                        rows.sort(key=lambda row:_target_fingerprint(row))
                    for logical in optional_dependants:
                        if fingerprint not in ref_targets(logical,value):continue
                        vcs_optional_tasks[normalized].add(logical)
                        plan=task_plan[logical]
                        if normalized not in plan['vcs'] and normalized not in plan['optional_vcs']:
                            plan['optional_vcs']=sorted([*plan['optional_vcs'],normalized])
                        rows=plan.setdefault('vcs_targets',{}).setdefault(normalized,[])
                        if target.as_dict() not in rows:rows.append(target.as_dict())
                        rows.sort(key=lambda row:_target_fingerprint(row))
                    if normalized not in vcs_frozen:pending.add(normalized)
            for fingerprint,(target,deps,build_steps) in sorted(deps_by_target.items()):
                dependants = {task for task in required_dependants | optional_dependants
                              if fingerprint in ref_targets(task, value)}
                if deps:
                    key=pip_group_key(target,deps)
                    group = groups.setdefault(key, {'target':target.as_dict(), 'requirements':sorted(set(deps)),
                        'constraints':[], 'preferred_versions':{}, 'no_deps':False, 'required':False,
                        'tasks':[], 'steps':[]})
                    if (group['target'] != target.as_dict() or group['requirements'] != sorted(set(deps))
                            or group['constraints'] or group['no_deps'] or group.get('preferred_versions')):
                        raise RuntimeError('inconsistent VCS Pip group identity')
                    group['required'] |= bool(required_dependants & dependants)
                    group['tasks'] = sorted(set(group['tasks']) | dependants)
                    group['steps'].append('VCS '+value)
                    vcs_groups[key].add(value)
                    build_steps.add(key)
                for task in dependants:
                    plan = task_plan[task]
                    plan['vcs_pip_steps'] = sorted(set(plan['vcs_pip_steps']) | build_steps)
            setup_source=git_file(folder,pinned,'setup.py') or ''
            if re.search(r'check_call\(\s*\[\s*["\']npm["\']\s*,\s*["\']install["\']',setup_source):
                vcs_npm_required.add(value)
                try:npm_package_json_closure(pool,folder,pinned,repo_ref,value)
                except (RuntimeError,subprocess.CalledProcessError,OSError,ValueError) as exc:
                    if required_dependants:
                        raise RuntimeError('VCS npm closure: '+str(exc)) from exc
                    vcs_optional_failures[value]='optional VCS npm closure unavailable: '+str(exc)
        except _native_guest_module().NativeGuestRequired as demand:
            vcs_frozen.pop(value, None)
            _persist_native_observation(pool, 'vcs:closure:' + value, demand, observations, required_native)
        except (RuntimeError,subprocess.CalledProcessError,OSError,ValueError) as exc:
            # Do not retain a freeze proof for a source whose required closure
            # could not be inspected. Optional `|| true` sources may fail exactly
            # as the upstream recipe permits.
            vcs_frozen.pop(value,None)
            vcs_failure('VCS fetch/closure failed: '+str(exc))
    _pool_progress('VCS dependency resolution',visited_vcs,visited_vcs,'sources visited','0 queued')
    _merge_deferred_build_groups(pool, groups)
    try:
        acquire_pip_groups(pool, groups)
    except _native_guest_module().NativeGuestRequired as demand:
        _persist_native_observation(pool, 'pip:closure-batch', demand, observations, required_native)
    for key, refs in vcs_groups.items():
        choice = getattr(pool, '_metadata_only_pip', {}).get(key)
        plan_path = _pip_plan_path(stage, key)
        failed = ((choice is not None and choice['status'] == 'optional-failed') or
                  (plan_path.is_file() and json.loads(plan_path.read_bytes()).get('optional_failed')))
        if failed:
            for ref in refs:
                vcs_optional_failures[ref] = 'optional VCS transitive solve unavailable'
    write_new(stage/'metadata'/'vcs-optional-failures.json',
              json.dumps(vcs_optional_failures,sort_keys=True,indent=2)+'\n')
    write_new(stage/'metadata'/'vcs-npm-required.json',json.dumps(sorted(vcs_npm_required),indent=2)+'\n')
    write_new(stage/'metadata'/'vcs-frozen.json',json.dumps(vcs_frozen,sort_keys=True,indent=2))
    # Freeze Git metadata only after all commits/tags/refs have been fetched.
    # Git FETCH_HEAD and refs are mutable during acquisition and must never be
    # hardlinked into content-addressed objects before that point.
    for kind in ('git','git-extra'):
        for path in sorted((stage/kind).rglob('*')):
            if path.is_file() and not path.is_symlink():
                pool.put(path,kind,path.relative_to(stage/kind).parts[0])
    # NPM lockfiles pinned via Subresource Integrity; no package scripts execute.
    npm_urls={}
    npm_done=0
    npm_total=sum(map(len,grouped.values()))
    _pool_progress('NPM lock analysis',0,npm_total,'commits')
    for repo,commits in sorted(grouped.items()):
        for commit in sorted(commits):
            for filename in git_files_named(mirrors[repo],commit,'package-lock.json'):
                source=git_file(mirrors[repo],commit,filename,required=True)
                try:lock=json.loads(source)
                except ValueError as exc:raise RuntimeError('invalid npm lockfile for '+repo+': '+filename) from exc
                def workspace(url, *, _repo=repo, _commit=commit, _filename=filename):
                    if (not isinstance(url,str) or Path(url).is_absolute()
                            or '..' in Path(url).parts or '\\' in url):
                        raise RuntimeError('unsafe npm workspace reference')
                    directory=str(Path(_filename).parent/url)
                    row=invoke(['git','--git-dir',mirrors[_repo],'ls-tree','-d',
                                _commit,'--',directory],capture=True).strip()
                    if not re.fullmatch(r'040000 tree [a-f0-9]{40}\t.+',row):
                        raise RuntimeError('npm workspace missing from pinned Git source: '+directory)
                found=npm_lock_urls(lock,repo+':'+filename,workspace_checker=workspace)
                for url,integ in found.items():
                    if url in npm_urls and npm_urls[url]!=integ:
                        raise RuntimeError('conflicting npm lockfile integrity for '+url)
                    npm_urls[url]=integ
            npm_done+=1
            _pool_progress('NPM lock analysis',npm_done,npm_total,'commits')
    plan_sri_closure(pool,npm_urls,'npm')
    # A pinned recipe may request a global npm CLI update outside its lockfile.
    # Freeze that CLI as an immutable SRI-verified dependency as well.
    if any('npm install --location=global npm' in cmd
           for task in tasks.values() for cmd in task['repo_script_list']):
        try: npm_global_bootstrap(pool)
        except (RuntimeError,OSError,ValueError) as exc:
            raise RuntimeError('required npm CLI acquisition failed: '+str(exc)) from exc
    seal_sri_discovery(pool)
    _pool_progress('Conda archive planning')
    acquired_transactions,_locked_base_python=discover_locked_conda(pool,conda_lock)
    if acquired_transactions!=conda_transaction_plan:
        raise RuntimeError('planned Conda transaction identities differ from prevalidated lock')
    if observations:
        raise _native_guest_module().NativeGuestRequired(observations, optional=observations.keys() - required_native)
    _collect_native_archive_evidence(pool)
    _collect_native_loading_options(pool, task_plan)
    _native_close(pool)
    with (Path(__file__).resolve().parents[1] / 'config/preparation.toml').open('rb') as stream:
        bootstrap=tomllib.load(stream)['bootstrap']
    bootstrap_url='https://repo.anaconda.com/miniconda/' + bootstrap['miniconda_archive']
    bootstrap_sha=bootstrap['miniconda_sha256']
    bootstrap_raw=pool.stage/'downloads'/hashlib.sha256(bootstrap_url.encode()).hexdigest()
    volume=_sha_archive_plan(pool,{bootstrap_sha:(bootstrap_url,bootstrap_raw)},'Miniconda bootstrap plan')
    size=volume[bootstrap_sha]['size']
    if type(size) is not int or size < 0:
        raise RuntimeError('Miniconda bootstrap lacks exact archive size')
    if volume[bootstrap_sha]['cached']:
        pool.reference(bootstrap_sha,'bootstrap','miniconda-installer',size)
        if pool.by_url.setdefault(bootstrap_url,bootstrap_sha) != bootstrap_sha:
            raise RuntimeError('Miniconda bootstrap origin differs')
    write_new(pool.stage/'metadata/bootstrap-acquisition.json', _planned_json({
        'sha256':bootstrap_sha,'url':bootstrap_url,'size':size}))
    if _POOL_PROGRESS is not None:
        _POOL_PROGRESS.close_volume(pool.links)
    # Only the current verified plan is published. Removing candidate aliases
    # cannot remove any previously published or retained content.
    for path in pool.objects.glob('*/*'):
        if path.name not in pool.links:
            path.unlink()
    _pool_progress('Verifying final pool inventory')
    audit_inventory(pool,task_plan,envplan,gitplan,args.operation_id,contract_tasks=tasks,
                    conda_transactions=conda_transaction_plan,
                    conda_lock_sha256=conda_lock_sha256)


def execute_locked_acquisition(argv):
    """Run only the transfer portion of a broker-sealed acquisition plan."""
    global _OPERATION_EVENT_FD
    parser = argparse.ArgumentParser()
    parser.add_argument('--plan-fd', required=True, type=int)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--stage', required=True, type=Path)
    parser.add_argument('--satisfied-fd', type=int)
    parser.add_argument('--sri-only', action='store_true')
    parser.add_argument('--operation-events-fd', required=True, type=int)
    args = parser.parse_args(argv)
    if os.geteuid() == 0:
        raise RuntimeError('refusing privileged acquisition account')
    signature = os.fstat(args.plan_fd)
    if (args.plan_fd <= 2 or not stat.S_ISREG(signature.st_mode)
            or signature.st_uid != 0 or signature.st_mode & 0o222):
        raise RuntimeError('locked acquisition requires a sealed manifest descriptor')
    if args.operation_events_fd <= 2 or not stat.S_ISFIFO(os.fstat(args.operation_events_fd).st_mode):
        raise RuntimeError('locked acquisition requires a private operation event channel')
    _OPERATION_EVENT_FD = args.operation_events_fd
    os.set_inheritable(_OPERATION_EVENT_FD, False)
    os.set_blocking(_OPERATION_EVENT_FD, False)
    with os.fdopen(args.plan_fd, 'rb') as stream:
        raw = stream.read()
    if hashlib.sha256(raw).hexdigest() != args.plan_sha256:
        raise RuntimeError('locked acquisition manifest changed')
    if (args.stage.is_symlink() or not args.stage.is_dir()
            or args.stage.stat().st_uid != os.geteuid() or args.stage.stat().st_mode & 0o077):
        raise RuntimeError('locked acquisition lacks a broker-admitted transfer stage')
    plan = json.loads(raw)
    if plan.get('schema') != 3:
        raise RuntimeError('unsupported locked acquisition schema')
    satisfied = ()
    if args.satisfied_fd is not None:
        import fcntl
        fd = args.satisfied_fd
        info = os.fstat(fd)
        if (fd <= 2 or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o222
                or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY):
            raise RuntimeError('locked acquisition lacks sealed local-object evidence')
        with os.fdopen(fd, 'rb') as stream:
            satisfied = json.load(stream)
        if not isinstance(satisfied, list) or not all(isinstance(sha, str) for sha in satisfied):
            raise RuntimeError('invalid locked local-object evidence')
    transport = Path(__file__).resolve().parents[1] / 'shared/gpt_trace_transport/local_templates.py'
    import runpy
    module = runpy.run_path(str(transport))

    def transfer(url, path, *, sha, limit):
        _validate_https_endpoint(url)
        return fetch(url, path, sha=sha, limit=limit)

    if args.sri_only:
        acquire_sri_archives(plan['sri_transfers'], args.stage, satisfied, transfer=fetch)
    else:
        module['acquire_locked_objects'](plan, args.stage, transfer, satisfied=satisfied)

def _pool_cli_entry():
    try:
        if sys.argv[1:2] == ['--conda-elementary-run']:
            _conda_elementary_entry()
        elif sys.argv[1:2] == ['--execute-acquisition']:
            execute_locked_acquisition(sys.argv[2:])
        else:
            main()
    except _native_guest_module().NativeGuestRequired as exc:
        if _NATIVE_STAGE is None:
            raise RuntimeError('unbound metadata native observation') from exc
        report = _native_requirement_paths(exc.requirements)
        if not report:
            raise RuntimeError('empty metadata native observation') from exc
        write_new(_NATIVE_STAGE/'metadata/target-metadata-native.json',
                  json.dumps(_native_request_batch(report, exc.optional), sort_keys=True))
        if _POOL_PROGRESS is not None:
            _POOL_PROGRESS.finish()
        raise SystemExit(_native_guest_module().NATIVE_METADATA_EXIT_CODE)
    except SystemExit as exc:
        if exc.code is None or exc.code == 0:
            raise
        if _POOL_PROGRESS is not None: _POOL_PROGRESS.finish()
        print('[pool] FAILED; data retained, no automatic cleanup:',str(exc),file=sys.stderr,flush=True)
        raise
    except BaseException as exc:
        if _POOL_PROGRESS is not None: _POOL_PROGRESS.finish()
        print('[pool] FAILED; data retained, no automatic cleanup:',str(exc),file=sys.stderr,flush=True)
        raise


if __name__=='__main__':
    _pool_cli_entry()

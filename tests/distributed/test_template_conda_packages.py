from __future__ import annotations

import importlib.util
import itertools
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


trace = load('template_conda_package_trace', 'infra/workstation/image/template_conda_trace.py')
watch_module = load('template_conda_package_watch', 'shared/gpt_trace_transport/operation_watch.py')


@pytest.fixture
def native():
    calls = []
    events = []
    group = namedtuple('ActionGroup', 'type pkg_data actions target_prefix')

    class Action:
        verified = False

        def __init__(self, name, error=None):
            self.name = name
            self.error = error

        def verify(self):
            calls.append(('verify', self.name))
            self.verified = True
            return self.error

        def execute(self):
            calls.append(('execute', self.name))
            if self.error:
                raise self.error

        def reverse(self):
            calls.append(('reverse', self.name))

    class Record(Action):
        def __init__(self, package):
            super().__init__(package.name)
            self.package_info = package

        def execute(self):
            return super().execute()

        def reverse(self):
            return super().reverse()

    class Compile(Action):
        def __init__(self, context, package, prefix, sources, targets):
            super().__init__(package.name)
            self.transaction_context = context
            self.package_info = package
            self.target_prefix = prefix
            self.source_short_paths = tuple(sources)
            self.target_short_paths = tuple(targets)
            self._execute_successful = False

        def execute(self):
            calls.append(('compile', self.name, self.source_short_paths, self.target_short_paths))
            if self.error:
                raise self.error
            self._execute_successful = True

        def reverse(self):
            if self._execute_successful:
                calls.append(('uncompile', self.name))

    class Aggregate(Compile):
        def __init__(self, *individuals):
            first = individuals[0]
            super().__init__(first.transaction_context, first.package_info, first.target_prefix,
                             set(itertools.chain.from_iterable(a.source_short_paths for a in individuals)),
                             set(itertools.chain.from_iterable(a.target_short_paths for a in individuals)))

    class Transaction:
        @staticmethod
        def _verify_individual_level(groups):
            errors = []
            for action in itertools.chain.from_iterable(g.actions for batch in groups for g in batch):
                if not action.verified:
                    error = action.verify()
                    if error:
                        errors.append(error)
            return errors

        @staticmethod
        def _execute_actions(group):
            try:
                for action in group.actions:
                    action.execute()
            except Exception as exc:
                Transaction._reverse_actions(group)
                return exc

        @staticmethod
        def _reverse_actions(group, reverse_from_idx=-1):
            actions = group.actions if reverse_from_idx < 0 else group.actions[:reverse_from_idx + 1]
            for action in reversed(actions):
                action.reverse()
            return []

        @staticmethod
        def _verify_prefix_level(argument):
            return argument

        @staticmethod
        def _make_link_actions(context, package_info, *args):
            return package_info

        _make_entry_point_actions = _make_link_actions
        _make_compile_actions = _make_link_actions

    class FetchExtract:
        @staticmethod
        def make_actions_for_record(record):
            return record

    link = SimpleNamespace(UnlinkLinkTransaction=Transaction, AggregateCompileMultiPycAction=Aggregate,
                           make_unlink_actions=lambda context, prefix, record: record,
                           read_package_info=lambda record, cache_record: record,
                           run_script=lambda prefix, prec, action='post-link', *args, **kwargs: True)
    cache = SimpleNamespace(ProgressiveFetchExtract=FetchExtract,
                            do_cache_action=lambda prec, *args, **kwargs: prec,
                            do_extract_action=lambda prec, *args, **kwargs: prec,
                            do_cleanup=lambda actions: None, do_reverse=lambda actions: None)
    action_method = Action.verify
    trace.instrument_package_actions(link, cache, SimpleNamespace(CreatePrefixRecordAction=Record, CompileMultiPycAction=Compile,
                                                     get_python_short_path=lambda version: "bin/python"),
                                     lambda *event: events.append(event))
    assert Action.verify is action_method
    return SimpleNamespace(Action=Action, Record=Record, Compile=Compile, Aggregate=Aggregate, Group=group, Transaction=Transaction,
                           link=link, cache=cache, calls=calls, events=events)


def test_verification_groups_preserve_native_order_and_errors(native):
    a, b = (SimpleNamespace(name=name) for name in ('alpha', 'beta'))
    first, second = ValueError('first'), ValueError('second')
    files = [native.Action(str(i)) for i in range(1000)]
    files[123].error = first
    files[567].verified = True
    other = native.Action('other', second)
    records = tuple(native.Record(package) for package in (a, b))
    groups = ((native.Group('link', a, files, '/prefix'), native.Group('link', b, (other,), '/prefix')),
              (native.Group('record', None, records, '/prefix'),))
    assert native.Transaction._verify_individual_level(groups) == [first, second]
    assert native.calls == [('verify', action.name) for action in (*files[:567], *files[568:], other, *records)]
    assert len(native.events) == 8
    assert [label for kind, _, label in native.events if kind == 'begin'] == [
        'conda:verify:link:alpha', 'conda:verify:link:beta',
        'conda:verify:record:alpha', 'conda:verify:record:beta']


def test_execute_native_group_and_rollback_without_per_file_events(native):
    pkg = SimpleNamespace(name='alpha')
    actions = [native.Action(str(i)) for i in range(1000)]
    error = ValueError('link failed')
    actions[-1].error = error
    group = native.Group('link', pkg, actions, '/prefix')
    assert native.Transaction._execute_actions(group) is error
    assert native.calls == [('execute', action.name) for action in actions] + [
        ('reverse', action.name) for action in reversed(actions)]
    assert [(kind, label) for kind, _, label in native.events] == [
        ('begin', 'conda:execute:link:alpha'), ('begin', 'conda:reverse:link:alpha'),
        ('end', 'conda:reverse:link:alpha'), ('end', 'conda:execute:link:alpha')]


def test_record_group_has_one_deadline_per_package(native):
    records = tuple(native.Record(SimpleNamespace(name=name)) for name in ('alpha', 'beta'))
    group = native.Group('record', None, records, '/prefix')
    assert native.Transaction._execute_actions(group) is None
    assert native.Transaction._reverse_actions(group) == []
    assert native.calls == [('execute', 'alpha'), ('execute', 'beta'), ('reverse', 'beta'), ('reverse', 'alpha')]
    assert len(native.events) == 8
    assert [label for kind, _, label in native.events if kind == 'begin'] == [
        'conda:execute:record:alpha', 'conda:execute:record:beta',
        'conda:reverse:record:beta', 'conda:reverse:record:alpha']


def test_group_deadline_does_not_reset_on_nested_or_concurrent_events(native, monkeypatch):
    now = 0.0
    monkeypatch.setattr(watch_module.time, 'monotonic', lambda: now)
    watchdog = watch_module.OperationWatch(180, prefix=b'GPTTRACE_TEMPLATE ', description='template')

    def feed(kind, identity, label):
        watchdog.feed(f'GPTTRACE_TEMPLATE {kind} conda-{identity}-{label}\n'.encode())

    feed('begin', 1, 'execute-link-alpha')
    now = 100
    feed('begin', 2, 'execute-link-beta')
    now = 179
    feed('end', 2, 'execute-link-beta')
    assert watchdog.check() == 1
    now = 180
    with pytest.raises(TimeoutError, match='execute-link-alpha'):
        watchdog.check()


def test_package_hooks_keep_original_return_values(native):
    pkg = SimpleNamespace(name='alpha')
    assert native.Transaction._make_link_actions({}, pkg) is pkg
    assert native.cache.ProgressiveFetchExtract.make_actions_for_record(pkg) is pkg
    assert native.cache.do_extract_action(pkg, None, None) is pkg
    assert native.link.run_script('/prefix', pkg, 'post-link', activate=True)
    assert [label for kind, _, label in native.events if kind == 'begin'] == [
        'conda:_make_link_actions:alpha', 'conda:prepare-package:alpha',
        'conda:do_extract_action:alpha', 'conda:script:post-link:alpha']


def test_aggregate_uses_one_pool_and_native_rollback(native, monkeypatch):
    context = {'target_python_version': '3.8'}
    a = native.Compile(context, SimpleNamespace(name='alpha'), '/prefix',
                       ('a.py', 'shared.py'), ('a.pyc', 'shared.pyc'))
    b = native.Compile(context, SimpleNamespace(name='beta'), '/prefix',
                       ('b.py', 'shared.py'), ('b.pyc', 'shared.pyc'))
    seen = []
    def pool(python, prefix, jobs, emit, events, *, on_submit):
        seen.append((python, prefix, jobs))
        for job in jobs:
            on_submit(job)
        return {'compiled': len(jobs)}
    monkeypatch.setattr(trace, '_compile_pool', pool)
    aggregate = native.Aggregate(a, b)
    group = native.Group('compile', None, (aggregate,), '/prefix')
    assert native.Transaction._execute_actions(group) is None
    assert seen == [(Path('/prefix/bin/python'), '/prefix', (('alpha', 'a.py', 'a.pyc'),
                     ('alpha', 'shared.py', 'shared.pyc'), ('beta', 'b.py', 'b.pyc')))]
    assert a._execute_successful and b._execute_successful
    assert native.Transaction._reverse_actions(group) == []
    assert native.calls == [('uncompile', 'beta'), ('uncompile', 'alpha')]
    assert not a._execute_successful and not b._execute_successful


def test_aggregate_rolls_back_only_admitted_packages(native, monkeypatch):
    context = {'target_python_version': '3.8'}
    a, b = (native.Compile(context, SimpleNamespace(name=name), '/prefix',
                          (name+'.py',), (name+'.pyc',)) for name in ('alpha', 'beta'))
    failure = RuntimeError('compiler failed')
    def pool(python, prefix, jobs, emit, events, *, on_submit):
        on_submit(jobs[0])
        raise failure
    monkeypatch.setattr(trace, '_compile_pool', pool)
    group = native.Group('compile', None, (native.Aggregate(a, b),), '/prefix')
    assert native.Transaction._execute_actions(group) is failure
    assert native.calls == [('uncompile', 'alpha')]
    assert not a._execute_successful and not b._execute_successful


def test_parallelism_responds_to_measured_io_pressure():
    assert trace._next_parallelism(1, 4, 1_000_000, 0) == 2
    assert trace._next_parallelism(3, 4, 1_000_000, 800_000) == 2
    assert trace._next_parallelism(2, 4, 1_000_000, 500_000) == 2
    assert trace._next_parallelism(1, 4, 1_000_000, 900_000) == 1
    assert trace._next_parallelism(4, 4, 1_000_000, 0) == 4
    with pytest.raises(RuntimeError):
        trace._next_parallelism(2, 4, 1_000_000, -1)


def test_real_target_workers_reuse_verified_bytecode_across_prefixes(tmp_path, monkeypatch):
    import importlib.util
    import marshal
    import os
    import py_compile
    import sys
    import types
    monkeypatch.delenv('SOURCE_DATE_EPOCH', raising=False)
    monkeypatch.setattr(trace, '_io_full_total', lambda: 0)
    sources = ('lib/alpha.py', 'lib/beta.py', 'lib/gamma.py')
    jobs = [('fixture', name, importlib.util.cache_from_source(name)) for name in sources]
    cache = tmp_path/'receipts'
    events = []
    counter = itertools.count(1)
    def prepare(name, timestamp):
        root = tmp_path/name
        (root/'lib').mkdir(parents=True)
        for index, path in enumerate(sources):
            (root/path).write_text('def f():\n    return '+str(index)+'\n')
            os.utime(root/path, (timestamp, timestamp))
        return root
    a, b = prepare('one', 1700000000), prepare('two', 1700000001)
    def build(prefix):
        return trace._compile_pool(sys.executable, prefix, jobs, lambda *event: events.append(event), counter,
                                   controls=(20, 1, 5), directory=cache)
    assert build(a) == {'compiled': 3}
    assert build(b) == {'reused': 3}
    assert len(events) == 12
    for _, source, target in jobs:
        original, reused = (a/target).read_bytes(), (b/target).read_bytes()
        assert original[:8] == reused[:8] and original[8:12] != reused[8:12]
        assert original[16:] == reused[16:]
        assert not (a/target).samefile(b/target)
        assert marshal.loads(reused[16:]).co_filename == source
        scope = {}; exec(marshal.loads(reused[16:]), scope)
        assert isinstance(scope['f'], types.FunctionType)
        monkeypatch.chdir(b)
        expected = target+'.native'
        py_compile.compile(source, cfile=expected, doraise=True)
        assert (b/expected).read_bytes() == reused
    (b/sources[0]).write_text('answer = 99\n')
    assert build(b) == {'compiled': 1, 'reused': 2}


def test_receipt_digest_mismatch_is_not_a_cache_miss(tmp_path, monkeypatch):
    import importlib.util
    monkeypatch.chdir(tmp_path)
    source = 'fixture.py'; target = importlib.util.cache_from_source(source)
    Path(source).write_text('answer = 42\n')
    db = trace._cache_database(tmp_path/'receipts', 10)
    try:
        assert trace._compile_one(db, 'fixture', source, target) == 'compiled'
        db.execute("UPDATE receipts SET sha = 'invalid'")
        with pytest.raises(RuntimeError, match='receipt differs'):
            trace._compile_one(db, 'fixture', source, target)
    finally:
        db.close()


def test_hash_invalidation_matches_native_compiler(tmp_path, monkeypatch):
    import importlib.util
    import py_compile
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('SOURCE_DATE_EPOCH', '1')
    source = 'fixture.py'; target = importlib.util.cache_from_source(source)
    Path(source).write_text('answer = 42\n')
    db = trace._cache_database(tmp_path/'receipts', 10)
    try:
        assert trace._compile_one(db, 'fixture', source, target) == 'compiled'
        py_compile.compile(source, cfile='native.pyc', doraise=True)
        assert Path(target).read_bytes() == Path('native.pyc').read_bytes()
        assert trace._compile_one(db, 'fixture', source, target) == 'reused'
    finally:
        db.close()


def test_worker_deadline_terminates_real_stalled_child(tmp_path, monkeypatch):
    import os
    import sys
    import time
    python = tmp_path/'stalled'
    python.write_text('#!'+sys.executable+'\nimport time\ntime.sleep(60)\n')
    python.chmod(0o700)
    monkeypatch.setattr(trace, '_io_full_total', lambda: 0)
    events = []
    started = time.monotonic()
    with pytest.raises(TimeoutError, match='exceeded deadline'):
        trace._compile_pool(python, tmp_path, [('fixture', 'a.py', 'a.pyc')],
                            lambda *event: events.append(event), itertools.count(1),
                            controls=(1, 1, 1), directory=tmp_path/'receipts')
    assert time.monotonic() - started < 5
    assert [kind for kind, _, _ in events] == ['begin', 'end']


def test_worker_uses_target_interpreter_and_fails_on_invalid_target(tmp_path, monkeypatch):
    import sys
    monkeypatch.setattr(trace, '_io_full_total', lambda: 0)
    (tmp_path/'fixture.py').write_text('answer=42\n')
    with pytest.raises((ValueError, RuntimeError)):
        trace._compile_pool(sys.executable, tmp_path, [('fixture', 'fixture.py', 'incorrect.pyc')],
                            lambda *event: None, itertools.count(1),
                            controls=(10, 1, 2), directory=tmp_path/'receipts')
    assert not (tmp_path/'incorrect.pyc').exists()


def test_pool_reuses_workers_and_increases_capacity_on_observed_low_pressure(tmp_path, monkeypatch):
    import importlib.util
    import os
    import shlex
    import sys
    if len(os.sched_getaffinity(0)) < 2:
        pytest.skip('requires two available logical CPUs')
    starts = tmp_path/'starts'
    wrapper = tmp_path/'worker'
    wrapper.write_text('#!/bin/sh\nprintf "%s\\n" "$$" >> '+shlex.quote(str(starts))+
                       '\nsleep 1.5\nexec '+shlex.quote(sys.executable)+' "$@"\n')
    wrapper.chmod(0o700)
    jobs = []
    for index in range(12):
        name = 'file'+str(index)+'.py'
        (tmp_path/name).write_text('answer=42\n')
        jobs.append(('fixture', name, importlib.util.cache_from_source(name)))
    monkeypatch.setattr(trace, '_io_full_total', lambda: 0)
    assert trace._compile_pool(wrapper, tmp_path, jobs, lambda *event: None, itertools.count(1),
                               controls=(20, 1, 5), directory=tmp_path/'receipts') == {'compiled': len(jobs)}
    assert 2 <= len(starts.read_text().splitlines()) < len(jobs)

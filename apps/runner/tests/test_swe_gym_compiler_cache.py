from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from gpt_trace_runner.superbench.adapters.swe_gym import guest_runtime as runtime


@pytest.fixture
def toolchain(tmp_path, monkeypatch):
    root = tmp_path / 'runtime'
    shared = tmp_path / 'cache'
    prefix = tmp_path / 'target'
    executables = tmp_path / 'bin'
    for folder in (root, shared, prefix, executables):
        folder.mkdir()
    metadata = prefix / 'conda-meta'
    metadata.mkdir()
    (metadata / 'python.json').write_text(json.dumps({
        'name': 'python', 'files': [], 'depends': [], 'version': '3.8', 'build': 'test',
    }))
    (root / 'os-manifest.json').write_text(json.dumps({
        'installed_after': {'gcc': {'version': 'fixture', 'architecture': 'fixture'}},
        'artifacts': {},
    }))
    gcc = shutil.which('gcc')
    gxx = shutil.which('g++')
    if gcc is None or gxx is None:
        pytest.skip('GCC and G++ are required for real compiler identity probes')
    launcher = executables / 'ccache'
    # Only the launcher is a fixture; the compiler probes and C compilation
    # below execute the real GCC toolchain. No cache-hit claim is made here.
    launcher.write_text('#!/bin/sh\nexec "$@"\n')
    launcher.chmod(0o755)
    monkeypatch.setattr(runtime, 'ROOT', root)
    monkeypatch.setattr(runtime, 'SHARED_WARM_CACHE_ROOT', shared)
    monkeypatch.setattr(runtime, 'COMPILER_HASHES_PATH', tmp_path / 'compiler-hashes.json')
    monkeypatch.setattr(runtime.sys, 'prefix', str(prefix))
    monkeypatch.setenv('PATH', str(executables) + os.pathsep + os.environ['PATH'])
    monkeypatch.setenv('CONDA_PREFIX', str(prefix))
    monkeypatch.setenv('GPT_TRACE_SHARED_WARM_CACHE', str(shared))
    monkeypatch.setenv('GPT_TRACE_COMPILER_GOLDEN_SHA256', 'a' * 64)
    monkeypatch.setenv('CC', shlex.join([gcc, '-DTEST_VALUE=42']))
    monkeypatch.setenv('CXX', shlex.join([gxx, '-std=c++17']))
    monkeypatch.delenv('GPTTRACE_TEMPLATE_TRACE', raising=False)
    for key in tuple(os.environ):
        if key.startswith('CCACHE_'):
            monkeypatch.delenv(key)
    return launcher, gcc, gxx, prefix


def apply_exports(text, monkeypatch):
    for line in text.splitlines():
        action, value = shlex.split(line)
        if action == 'unset':
            monkeypatch.delenv(value, raising=False)
        else:
            assert action == 'export'
            key, value = value.split('=', 1)
            monkeypatch.setenv(key, value)
    return {key: value for key, value in os.environ.items()
            if key in {'CC', 'CXX'} or key.startswith('CCACHE_')}


def test_repeated_configuration_preserves_compilers_arguments_and_namespace(toolchain, monkeypatch, tmp_path):
    launcher, gcc, gxx, _ = toolchain
    first = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    second = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    third = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    assert first == second == third
    assert shlex.split(third['CC']) == [str(launcher), gcc, '-DTEST_VALUE=42']
    assert shlex.split(third['CXX']) == [str(launcher), gxx, '-std=c++17']
    source = tmp_path / 'source.c'
    source.write_text('int test_value(void) { return TEST_VALUE; }\n')
    output = tmp_path / 'source.o'
    subprocess.run([*shlex.split(third['CC']), '-c', str(source), '-o', str(output)], check=True)
    assert output.read_bytes().startswith(b'\x7fELF')


def test_reconfiguration_recomputes_namespace_for_new_arguments_and_compiler(toolchain, monkeypatch):
    launcher, gcc, gxx, _ = toolchain
    original = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    monkeypatch.setenv('CC', shlex.join([str(launcher), gcc, '-DTEST_VALUE=7']))
    changed_args = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    assert original['CCACHE_NAMESPACE'] != changed_args['CCACHE_NAMESPACE']
    monkeypatch.setenv('CC', shlex.join([gxx, '-DTEST_VALUE=7']))
    changed_compiler = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    assert changed_args['CCACHE_NAMESPACE'] != changed_compiler['CCACHE_NAMESPACE']
    assert shlex.split(changed_compiler['CC']) == [str(launcher), gxx, '-DTEST_VALUE=7']
    assert apply_exports(runtime.compiler_cache_exports(), monkeypatch) == changed_compiler


def test_reconfiguration_rehashes_changed_compiler_executable(toolchain, monkeypatch, tmp_path):
    launcher, gcc, _, _ = toolchain
    driver = tmp_path / 'driver'
    driver.write_text('#!/bin/sh\nexec ' + shlex.quote(gcc) + ' "$@"\n')
    driver.chmod(0o755)
    monkeypatch.setenv('CC', str(driver))
    original = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    driver.write_text(driver.read_text() + '# new compiler bytes\n')
    changed = apply_exports(runtime.compiler_cache_exports(), monkeypatch)
    assert original['CC'] == changed['CC']
    assert original['CCACHE_NAMESPACE'] != changed['CCACHE_NAMESPACE']


@pytest.mark.parametrize('kind, message', [
    ('empty', 'ambiguous compiler cache launcher'),
    ('option', 'ambiguous compiler cache launcher'),
    ('nested', 'nested compiler cache launcher'),
    ('missing', 'configured target compiler is missing'),
    ('masquerade', 'ambiguous compiler cache launcher'),
    ('different-launcher', 'compiler cache launcher differs'),
    ('different-nested-launcher', 'compiler cache launcher differs'),
    ('copied-launcher', 'copy of the compiler cache launcher'),
    ('hardlink', 'nested compiler cache launcher'),
])
def test_invalid_launcher_commands_fail_closed(toolchain, monkeypatch, tmp_path, kind, message):
    launcher, gcc, _, _ = toolchain
    other = tmp_path / 'other'
    other.mkdir()
    alias = other / 'alias'
    alias.symlink_to(launcher)
    duplicate = other / launcher.name
    shutil.copyfile(launcher, duplicate)
    duplicate.chmod(0o755)
    copy = other / 'copy'
    shutil.copyfile(launcher, copy)
    copy.chmod(0o755)
    hardlink = other / 'hardlink'
    os.link(launcher, hardlink)
    cases = {
        'empty': [launcher],
        'option': [launcher, '--version'],
        'nested': [launcher, launcher, gcc],
        'missing': [launcher, other / 'absent'],
        'masquerade': [alias, gcc],
        'different-launcher': [duplicate, gcc],
        'different-nested-launcher': [launcher, duplicate, gcc],
        'copied-launcher': [launcher, copy, gcc],
        'hardlink': [launcher, hardlink, gcc],
    }
    monkeypatch.setenv('CC', shlex.join([str(x) for x in cases[kind]]))
    with pytest.raises(RuntimeError, match=message):
        runtime.compiler_cache_exports()


def test_repeated_activations_both_get_instrumentation(toolchain):
    _, _, _, prefix = toolchain
    activate = 'conda activate testbed'
    middle = 'git show'
    commands = runtime._with_compiler_cache([activate, middle, activate], prefix)
    assert commands == [activate, runtime._compiler_cache_shell(prefix), middle,
                        activate, runtime._compiler_cache_shell(prefix)]


@pytest.mark.parametrize('native', [False, True])
def test_recipe_failure_reports_actual_fragment_and_preserves_full_log(tmp_path, monkeypatch, native):
    monkeypatch.setenv('GPTTRACE_TEMPLATE_TRACE', '1')
    if native:
        monkeypatch.setenv('GPT_TRACE_NATIVE_ROUND', 'test-round')
    else:
        monkeypatch.delenv('GPT_TRACE_NATIVE_ROUND', raising=False)
    monkeypatch.setattr(runtime, '_template_operation', lambda _: contextlib.nullcontext())
    def run_recipe(args, *, cwd, env, input, log):
        return subprocess.run(args, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    monkeypatch.setattr(runtime, '_run_elementary_pip', run_recipe)
    previous = 'printf "fatal error: old.h: No such file or directory\\n"; head -c 50000 /dev/zero | tr "\\000" x'
    failed = 'printf "fatal error: new.h: No such file or directory\\n" >&2; exit 7'
    log = tmp_path / 'recipe.log'
    with pytest.raises(runtime.RecipeFailure) as error:
        runtime.shell([previous, failed, 'echo unreachable'], cwd=tmp_path, log=log)
    assert error.value.recipe_command == failed
    assert 'official setup failed (7)' in error.value.recipe_context
    assert 'command_index=1' in error.value.recipe_context
    assert str(log) in error.value.recipe_context
    assert error.value.recipe_diagnostic == 'fatal error: new.h: No such file or directory\n'
    assert error.value.native_observations == ({('header', 'new.h')} if native else None)
    assert 'old.h' in log.read_text()
    assert log.stat().st_size > 50000
    assert 'unreachable' not in log.read_text()


def load_builder():
    path = next(parent / 'scripts/build_local_templates.py' for parent in Path(__file__).resolve().parents
                if (parent / 'scripts/build_local_templates.py').is_file())
    spec = importlib.util.spec_from_file_location('test_compiler_cache_builder', path)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    return builder


def test_task_failure_survives_builder_and_host_summary(tmp_path, monkeypatch):
    builder = load_builder()
    # The task wrapper uses only stdlib and the exception's structured attributes.
    # Run the actual generated Bash/Python wrapper, not an imitation of it.
    body = '''class Failure(RuntimeError):
    pass
exc = Failure('prior diff ' * 2000)
exc.recipe_context = 'official setup failed (1); log=/task/recipe.log; command_index=11'
exc.recipe_diagnostic = 'unrelated output ' * 2000 + '\\nRuntimeError: nested compiler cache launcher\\n'
exc.recipe_command = 'cache_exports=$(configure); eval "$cache_exports"'
raise exc
'''
    program = builder.task_boot_program(body, 'fixture-task', 'b' * 64)
    result = subprocess.run(['/bin/bash', '-c', program], capture_output=True)
    assert result.returncode != 0
    record = json.loads(next(line[len(builder.TASK_FAILURE_PREFIX):] for line in result.stdout.decode().splitlines()
                             if line.startswith(builder.TASK_FAILURE_PREFIX)))
    assert record['command'] == 'cache_exports=$(configure); eval "$cache_exports"'
    combined = b'old diff\n' * 10000 + result.stdout + result.stderr
    image = tmp_path / 'warm.qcow2'
    def host_command(args, **kwargs):
        if args[0] == 'virt-cat':
            path = args[-1]
            if path.endswith('/swe-gym-lite-builder.log'):
                return subprocess.CompletedProcess(args, 0, stdout=combined, stderr=b'')
            if path.endswith('/gpt-trace-image-build-failed'):
                return subprocess.CompletedProcess(args, 0, stdout=b'1\n', stderr=b'')
            return subprocess.CompletedProcess(args, 0, stdout=b'APT output\n' * 1000, stderr=b'')
        return subprocess.CompletedProcess(args, 1, stdout=b'', stderr=b'')
    monkeypatch.setattr(builder.subprocess, 'run', host_command)
    summary = builder.guest_failure_diagnostics(image)[:3000]
    assert str(image) in summary
    assert 'task=fixture-task' in summary
    assert 'scope=' + 'b' * 64 in summary
    assert 'command_index=11' in summary
    assert 'log=/task/recipe.log' in summary
    assert 'RuntimeError: nested compiler cache launcher' in summary
    assert 'cache_exports=$(configure)' in summary

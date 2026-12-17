from __future__ import annotations

import hashlib
import os
import runpy
import shutil
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'


def compile_binary(source, output, *flags):
    file = output.with_name(output.name + '.c')
    file.write_text(source)
    subprocess.run(['gcc', '-fPIC', '-shared', str(file), *flags, '-o', str(output)], check=True)
    file.unlink()


@pytest.fixture
def installed_context(tmp_path, monkeypatch):
    runtime = runpy.run_path(str(ADAPTER / 'guest_runtime.py'))
    namespace = runtime['certify_native_loading'].__globals__
    prefix = tmp_path / 'prefix'
    venv.EnvBuilder(with_pip=False, symlinks=False).create(prefix)
    python = prefix / 'bin/python'
    purelib = Path(subprocess.check_output([str(python), '-I', '-c',
        "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True).strip())
    suffix = sysconfig.get_config_var('EXT_SUFFIX')
    provider_dir = purelib / 'provider' / 'native'
    provider_dir.mkdir(parents=True)
    provider = provider_dir / 'libfixture_runtime.so.1'
    compile_binary('int fixture_value(void) {return 7;}', provider,
                   '-Wl,-soname,' + provider.name)
    consumer_dir = purelib / 'consumer'
    consumer_dir.mkdir()
    root = consumer_dir / ('_native' + suffix)
    compile_binary('#include <Python.h>\nextern int fixture_value(void);\n'
        'static struct PyModuleDef m={PyModuleDef_HEAD_INIT,"_native",0,-1,0};\n'
        'PyMODINIT_FUNC PyInit__native(void){if(fixture_value()!=7){PyErr_SetString(PyExc_ImportError,"wrong value");return 0;}return PyModule_Create(&m);}',
        root, '-I'+sysconfig.get_path('include'), '-L'+str(provider_dir), '-l:'+provider.name)
    (consumer_dir / '__init__.py').write_text('')
    env = {key: value for key, value in os.environ.items() if not key.startswith('LD_')}
    env['PATH'] = str(prefix/'bin') + os.pathsep + env['PATH']
    evidence = {'python': str(python), 'prefix': str(prefix), 'env': env,
                'distributions': {'consumer': [str(root)], 'provider': [str(provider)]},
                'extension_suffixes': [suffix, '.so'], 'sys_path': [str(purelib)]}
    def inventory(prefix, selected, *, scope=None):
        return {**evidence, 'distributions': {name: files for name, files in evidence['distributions'].items()
                                               if selected is None or name in selected}}
    monkeypatch.setitem(namespace, '_target_elf_inventory', inventory)
    return runtime, prefix, evidence, root, provider


def test_real_import_certificate_resolves_exact_installed_provider(installed_context, tmp_path):
    runtime, prefix, evidence, root, provider = installed_context
    result = runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=5)
    assert result['unresolved_executables'] == {}
    assert len(result['alternatives']) == 1
    relative = root.relative_to(prefix).as_posix()
    assert result['roots'] == {relative: {'module': 'consumer._native',
                                            'sha256': hashlib.sha256(root.read_bytes()).hexdigest()}}
    option, = result['alternatives']
    assert option['bindings'] == {provider.name: {'path': provider.relative_to(prefix).as_posix(),
                                                'sha256': hashlib.sha256(provider.read_bytes()).hexdigest()}}
    assert option['mapped'] == {relative: [provider.name]}
    assert result['rejected'][0]['bindings'] == {}
    certificate = {'schema': 1, 'roots': result['roots'], **option}
    env = runtime['verify_native_loading_certificate'](prefix, certificate, directory=tmp_path/'aliases')
    assert env['LD_LIBRARY_PATH'] == str(tmp_path/'aliases')
    assert (tmp_path/'aliases'/provider.name).resolve() == provider
    provider.write_bytes(b'changed')
    with pytest.raises(RuntimeError, match='member bytes differ'):
        runtime['verify_native_loading_certificate'](prefix, certificate, directory=tmp_path/'aliases')


@pytest.mark.parametrize('variant', ['foreign', 'generic', 'symlink'])
def test_shadowed_extension_variant_is_not_a_target_entrypoint(installed_context, tmp_path, variant):
    runtime, prefix, evidence, root, provider = installed_context
    alternate = root.with_name('_native.so' if variant == 'generic' else
                               '_native.cpython-35m-x86_64-linux-gnu.so')
    if variant == 'symlink':
        root.rename(alternate)
        root.symlink_to(alternate.name)
    else:
        shutil.copyfile(root, alternate)
    evidence['distributions']['consumer'].insert(0, str(alternate))
    assert runtime['_elf_exports_python_module'](alternate)
    if variant != 'generic':
        assert not runtime['_native_loading_module'](alternate, evidence)
    result = runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=5)
    relative = root.relative_to(prefix).as_posix()
    assert set(result['roots']) == {relative}
    option, = result['alternatives']
    assert option['bindings'][provider.name]['path'] == provider.relative_to(prefix).as_posix()
    certificate = {'schema': 1, 'roots': result['roots'], **option}
    runtime['verify_native_loading_certificate'](prefix, certificate, directory=tmp_path/'aliases')
    assert alternate.read_bytes() == root.read_bytes()


def test_foreign_extension_without_admitted_target_variant_is_not_ignored(installed_context):
    runtime, prefix, evidence, root, _ = installed_context
    foreign = root.with_name('_native.cpython-35m-x86_64-linux-gnu.so')
    root.rename(foreign)
    evidence['distributions']['consumer'] = [str(foreign)]
    with pytest.raises(RuntimeError, match='native extension has no unique import identity'):
        runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=5)


def test_foreign_extension_with_unowned_target_variant_is_not_ignored(installed_context):
    runtime, prefix, evidence, root, _ = installed_context
    foreign = root.with_name('_native.cpython-35m-x86_64-linux-gnu.so')
    shutil.copyfile(root, foreign)
    evidence['distributions']['consumer'] = [str(foreign)]
    with pytest.raises(RuntimeError, match='native extension has no unique import identity'):
        runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=5)


def test_real_import_initialization_is_not_an_apt_requirement(installed_context):
    runtime, prefix, evidence, root, provider = installed_context
    (root.parent/'__init__.py').write_text('import ctypes\nfrom pathlib import Path\nctypes.CDLL(str(Path(__file__).parent.parent / '+repr(provider.relative_to(root.parent.parent).as_posix())+'))\n')
    result = runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=1)
    assert result['roots']
    assert result['alternatives'] == [{'bindings': {}, 'mapped': {root.relative_to(prefix).as_posix(): []}}]
    assert result['rejected'] == []


def test_ambiguous_providers_are_probed_not_selected_by_name(installed_context):
    runtime, prefix, evidence, root, provider = installed_context
    alternative = provider.parent.parent/'alternative'/provider.name
    alternative.parent.mkdir()
    compile_binary('int fixture_value(void) {return 8;}', alternative, '-Wl,-soname,'+provider.name)
    evidence['distributions']['competing'] = [str(alternative)]
    result = runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=3)
    assert len(result['alternatives']) == 1
    assert result['alternatives'][0]['bindings'][provider.name]['path'] == provider.relative_to(prefix).as_posix()
    assert len(result['rejected']) == 2


def test_locked_activation_loads_provider_and_restores_environment(installed_context):
    runtime, prefix, evidence, root, provider = installed_context
    result = runtime['certify_native_loading'](prefix, selected={'consumer'}, budget=5)
    certificate = {'schema': 1, 'roots': result['roots'], **result['alternatives'][0]}
    runtime['_install_native_loading_activation'](prefix, certificate)
    activate = prefix/'etc/conda/activate.d/gpttrace-native-loading.sh'
    deactivate = prefix/'etc/conda/deactivate.d/gpttrace-native-loading.sh'
    directory = runtime['_native_loading_directory'](prefix)
    env = dict(evidence['env'], LD_LIBRARY_PATH=str(prefix/'lib'))
    completed = subprocess.run(['/bin/bash', '-ec',
        'source "$1"; source "$1"; "$3" -I -c "import consumer._native"; '
        'printf "%s\\n" "$LD_LIBRARY_PATH"; source "$2"; printf "%s\\n" "$LD_LIBRARY_PATH"',
        'activation', str(activate), str(deactivate), evidence['python']],
        env=env, check=True, capture_output=True, text=True)
    assert completed.stdout.splitlines() == [str(prefix/'lib')+os.pathsep+str(directory), str(prefix/'lib')]
    certificate['mapped'] = {root.relative_to(prefix).as_posix(): []}
    with pytest.raises(RuntimeError, match='unused bindings'):
        runtime['_validate_native_loading_certificate'](certificate)


def test_native_options_reject_unproved_scope_and_lock_only_proved_configuration():
    pool = runpy.run_path(str(ROOT/'scripts/superbench_pool.py'))
    identity = hashlib.sha256(b'candidate').hexdigest()
    root = 'lib/python/site-packages/pkg/_native.so'
    provider = 'lib/python/site-packages/provider/libfixture.so.1'
    binding = {'path': provider, 'sha256': identity}
    cert = {'schema': 1, 'roots': {root: {'module': 'pkg._native', 'sha256': identity}},
            'bindings': {'libfixture.so.1': binding}, 'mapped': {root: ['libfixture.so.1']}}
    base = {'coverage': 'targeted-cross-wheel-edges', 'uninspected': []}
    recipes = {'task': {'proved': {}, 'invalid': {}}}
    options = {'schema': 1, 'options': {'task': {
        'proved': {**base, 'status': 'proved', 'certificates': [cert]},
        'invalid': {**base, 'status': 'unproved-population', 'certificates': []}}}}
    assert pool['native_loading_admissible_options'](recipes, options) == {'task': {'proved': {}}}
    projected, generated = pool['project_native_loading_plan']({'files': []}, options, {'task': 'proved'})
    name = 'metadata/native-loading-plan.json'
    assert generated[name]['recipes']['task']['certificate'] == cert
    assert projected['files'][0]['sha256'] == hashlib.sha256(pool['_planned_json'](generated[name])).hexdigest()
    with pytest.raises(RuntimeError, match='not admitted'):
        pool['project_native_loading_plan']({'files': []}, options, {'task': 'invalid'})

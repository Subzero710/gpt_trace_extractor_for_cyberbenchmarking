from __future__ import annotations

import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'


def test_real_loader_keeps_missing_transitive_sonames_after_relocation_error(tmp_path, monkeypatch):
    runtime = runpy.run_path(str(ADAPTER/'guest_runtime.py'))
    verify = runtime['verify_native_elf']
    namespace = verify.__globals__
    native = runpy.run_path(str(ADAPTER/'os_packages.py'))
    scope = native['native_scope']('environment', 'fixture')
    private_root = tmp_path/'private'
    private = private_root/scope
    private.mkdir(parents=True)
    prefix = tmp_path/'prefix'
    binaries = prefix/'bin'
    binaries.mkdir(parents=True)
    python = Path(sys.executable).resolve()
    environment = {key: value for key, value in os.environ.items() if not key.startswith('LD_')}
    environment.update(PATH=str(binaries), LD_LIBRARY_PATH=str(private))
    monkeypatch.setitem(namespace, '_private_os_tools', lambda: {
        **native, 'PRIVATE_LIBRARY_ROOT': private_root,
        'private_library_environment': lambda scope, env, *, prefix: env,
    })
    monkeypatch.setitem(namespace, '_target_elf_inventory', lambda prefix, selected, *, scope: {
        'python': str(python), 'env': environment, 'distributions': {}, 'extension_suffixes': [],
    })

    def compile(source, output, *args):
        path = tmp_path/(output.name+'.c')
        path.write_text(source)
        subprocess.run(['gcc', str(path), *args, '-o', str(output)], check=True)

    incompatible = private/'libfixture_incompatible.so.1'
    compile('int wanted(void) {return 1;}', incompatible, '-shared', '-fPIC', '-Wl,-soname,'+incompatible.name)
    consumer = binaries/'abi-consumer'
    compile('extern int wanted(void); int main(void) {return wanted();}', consumer,
            '-L'+str(private), '-l:'+incompatible.name)
    compile('int other(void) {return 1;}', incompatible, '-shared', '-fPIC', '-Wl,-soname,'+incompatible.name)
    leaf = private/'libfixture_missing_leaf.so.1'
    parent = private/'libfixture_parent.so.1'
    compile('int leaf(void) {return 2;}', leaf, '-shared', '-fPIC', '-Wl,-soname,'+leaf.name)
    compile('extern int leaf(void); int parent(void) {return leaf();}', parent,
            '-shared', '-fPIC', '-Wl,-soname,'+parent.name, '-L'+str(private), '-l:'+leaf.name)
    compile('extern int parent(void); int main(void) {return parent();}', binaries/'missing-consumer',
            '-L'+str(private), '-l:'+parent.name, '-Wl,-rpath-link,'+str(private))
    leaf.unlink()

    with pytest.raises(runtime['NativeELFRelocationError'], match='undefined symbol: wanted'):
        verify(prefix, scope=scope)
    errors = []
    requests = verify(prefix, scope=scope, relocation_errors=errors)
    assert len(errors) == 1 and 'undefined symbol: wanted' in errors[0]
    key, = requests
    assert key.startswith('soname:'+leaf.name+'@') and key.endswith('#'+scope)
    assert all(path.endswith('/'+leaf.name) for path in requests[key])
    assert native['native_requirement_paths'](requests) == requests

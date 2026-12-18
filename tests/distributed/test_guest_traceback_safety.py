"""The guest must not inspect live Python frames from a native watchdog thread."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def test_guest_execution_without_asynchronous_traceback(tmp_path):
    job = tmp_path / 'job'
    job.mkdir()
    timeout = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']['timeout_seconds']
    request = {
        'schema': 1, 'source': str(ROOT), 'root': str(tmp_path),
        'argv': [sys.executable, '-c', 'print("completed")'],
        'env': {'PATH': os.defpath, 'HOME': str(tmp_path)},
        'interpreter': None, 'timeout': timeout, 'metadata_build': False,
        'install_apt': False, 'capture_build_requirements': False,
        'conda_abi': False, 'native_loading': False, 'has_input': False,
        'build_resolver': False, 'conda_archive_resolver': False,
        'context': None, 'local': str(tmp_path), 'git_clone_evidence': None,
    }
    (job / 'request.json').write_text(json.dumps(request))
    launcher = '''import faulthandler, runpy, sys

def forbidden(*args, **kwargs):
    raise AssertionError('asynchronous traceback watchdog started')

faulthandler.dump_traceback_later = forbidden
script, job = sys.argv[1:]
sys.argv = [script, '--execute', job]
runpy.run_path(script, run_name='__main__')
'''
    subprocess.run([sys.executable, '-I', '-B', '-c', launcher,
                    str(ROOT / 'scripts/native_guest_execution.py'), str(job)],
                   check=True, timeout=timeout, capture_output=True)
    result = json.loads((job / 'result.json').read_bytes())
    stack = (job / 'guest-stack.log').read_text()
    assert result == {'ok': True}
    assert (job / 'stdout').read_bytes() == b'completed\n'
    assert not stack

"""Synthetic Pip process trees exercising the production instrumentation boundary."""
from pathlib import Path
import os


def fake_pip(root, body):
    root = Path(root)
    project = root / 'pip'
    for directory in (project, project / '_internal', project / '_internal/req', project / '_internal/cli'):
        directory.mkdir()
        (directory / '__init__.py').write_text('')
    (project / '__main__.py').write_text(body)
    (project / '_internal/req/req_install.py').write_text('''class InstallRequirement:
    def install(self, *args, **kwargs):
        raise AssertionError('process-tree fixture does not install distributions')

    def uninstall(self, *args, **kwargs):
        raise AssertionError('process-tree fixture does not uninstall distributions')
''')
    (project / '_internal/cli/main.py').write_text('''import runpy

def main():
    runpy.run_module('pip.__main__', run_name='__main__')
    return 0
''')
    return {'root': root, 'env': {
        'PATH': os.environ['PATH'], 'PYTHONPATH': str(root),
        'PYTHONDONTWRITEBYTECODE': '1'}}

import json
import subprocess

import build_local_templates as builder


def test_task_failure_survives_builder_and_host_summary(tmp_path, monkeypatch):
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

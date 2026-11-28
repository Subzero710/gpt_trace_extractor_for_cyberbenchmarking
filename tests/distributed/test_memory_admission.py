import importlib.util
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MemoryAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builder = load('build_local_templates')
        cls.pool = load('superbench_pool')
        cls.policy = tomllib.loads((ROOT / 'config/preparation.toml').read_text())

    def test_metadata_guest_uses_minimum_and_preserves_one_worker_budget(self):
        guest = self.policy['build']['memory_min_mb']
        worker = self.policy['acquisition']['pip_solver_worker_memory_mb']
        for available in (guest + worker, guest + worker + guest):
            with patch.object(Path, 'read_text', return_value=f'MemAvailable: {available*1024} kB\n'):
                self.assertEqual(self.builder.guest_resources(metadata_worker_mb=worker)[0], guest)
        with patch.object(Path, 'read_text', return_value=f'MemAvailable: {(guest+worker-1)*1024} kB\n'):
            with self.assertRaisesRegex(RuntimeError, 'insufficient available memory'):
                self.builder.guest_resources(metadata_worker_mb=worker)

    def test_template_guest_uses_live_memory_without_fixed_reserve(self):
        minimum = self.policy['build']['memory_min_mb']
        cap = self.policy['build']['memory_cap_mb']
        for available in (minimum, cap, cap + minimum):
            with patch.object(Path, 'read_text', return_value=f'MemAvailable: {available*1024} kB\n'):
                self.assertEqual(self.builder.guest_resources()[0], min(available, cap)//256*256)
        with patch.object(Path, 'read_text', return_value=f'MemAvailable: {(minimum-1)*1024} kB\n'):
            with self.assertRaisesRegex(RuntimeError, 'insufficient available memory'):
                self.builder.guest_resources()

    def test_solver_uses_live_headroom_and_respects_cgroup(self):
        worker = self.policy['acquisition']['pip_solver_worker_memory_mb']
        io_workers = self.policy['acquisition']['workers']
        original = Path.read_text
        for available, limit, expected in ((3*worker, 'max', 3), (3*worker, str(2*worker*1048576), 2), (worker-1, 'max', 0)):
            def read(path, *args, **kwargs):
                values = {'/proc/meminfo': f'MemAvailable: {available*1024} kB\n',
                          '/proc/self/cgroup': '0::/\n',
                          '/sys/fs/cgroup/cpu.max': 'max 100000\n',
                          '/sys/fs/cgroup/memory.max': limit+'\n',
                          '/sys/fs/cgroup/memory.current': '0\n'}
                return values[str(path)] if str(path) in values else original(path, *args, **kwargs)
            with patch.object(Path, 'read_text', new=read), \
                 patch.object(Path, 'is_file', return_value=True), \
                 patch.object(self.pool.os, 'sched_getaffinity', return_value=set(range(8))):
                if expected:
                    self.assertEqual(self.pool._pip_worker_controls(), (expected, io_workers))
                else:
                    with self.assertRaisesRegex(RuntimeError, 'insufficient verified memory budget'):
                        self.pool._pip_worker_controls()

import json
import os
import sys
import time
from pathlib import Path


def memory_fields(path):
    return {key: int(value.split()[0]) for line in path.read_text().splitlines()
            for key, sep, value in [line.partition(':')]
            if sep and value.strip().endswith(' kB')}


def pressure_observation(path):
    try:
        return {'value': path.read_text()}
    except FileNotFoundError:
        return {'error': 'kernel memory PSI interface unavailable'}


def counters(path):
    return {key: int(value) for key, value in
            (line.split() for line in path.read_text().splitlines())}


def psi(path):
    try:
        return {parts[0]: {key: int(value) if key == 'total' else float(value)
                           for key, value in (item.split('=', 1) for item in parts[1:])}
                for line in path.read_text().splitlines() if (parts := line.split())}
    except FileNotFoundError:
        return {'error': 'PSI unavailable: ' + str(path)}


def pressure_set(root):
    return {name: psi(root / name) for name in ('memory', 'io', 'cpu')}


def io_cgroup(path):
    try:
        return {parts[0]: {key: int(value) for key, value in
                          (item.split('=', 1) for item in parts[1:])}
                for line in path.read_text().splitlines() if (parts := line.split())}
    except FileNotFoundError:
        return {'error': 'I/O accounting unavailable: ' + str(path)}


def cgroup_io_snapshot(path):
    return {'io_stat': io_cgroup(path / 'io.stat'),
            'io_pressure': psi(path / 'io.pressure'),
            'cpu_pressure': psi(path / 'cpu.pressure')}


def disk_snapshot():
    rows = {}
    for line in Path('/proc/diskstats').read_text().splitlines():
        major, minor, name, *values = line.split()
        v = list(map(int, values))
        if len(v) < 11:
            continue  # Legacy partition format has no latency counters.
        device = major + ':' + minor
        rows[device] = {'name': name, 'counters': v,
                        'partition': (Path('/sys/dev/block') / device / 'partition').exists()}
    return rows


def disk_rates(previous, current, elapsed):
    rows = []
    for device, row in current.items():
        old = previous.get(device)
        if not old or old['name'] != row['name']:
            continue
        a, b = old['counters'], row['counters']
        d = [y - x for x, y in zip(a, b)]
        if any(value < 0 for i, value in enumerate(d) if i != 8):
            continue  # Counter reset or device replacement; no rate established.
        if not any(d[i] for i in range(len(d)) if i != 8) and not b[8]:
            continue
        reads, writes = d[0], d[4]
        rows.append({'device': device, 'name': row['name'], 'partition': row['partition'],
                     'read_MiB_s': d[2] * 512 / 1048576 / elapsed,
                     'write_MiB_s': d[6] * 512 / 1048576 / elapsed,
                     'read_iops': reads / elapsed, 'write_iops': writes / elapsed,
                     'read_await_ms': d[3] / reads if reads else None,
                     'write_await_ms': d[7] / writes if writes else None,
                     'busy_percent': d[9] / (10 * elapsed),
                     'avg_queue_depth': d[10] / (1000 * elapsed), 'in_flight': b[8],
                     'discard_iops': d[11] / elapsed if len(d) >= 15 else None,
                     'flush_iops': d[15] / elapsed if len(d) >= 17 else None,
                     'flush_await_ms': d[16] / d[15] if len(d) >= 17 and d[15] else None})
    return sorted(rows, key=lambda r: r['busy_percent'], reverse=True)


def process_snapshot(proc_root, member_pids=None):
    rows, blocked, denied = {}, [], 0
    for path in proc_root.iterdir():
        if not path.name.isdecimal():
            continue
        try:
            raw = (path / 'stat').read_text()
            prefix, _, tail = raw.rpartition(')')
            fields = tail.split()
            pid, start = int(path.name), int(fields[19])
            row = {'pid': pid, 'start_ticks': start, 'ppid': int(fields[1]),
                   'comm': prefix.split('(', 1)[1], 'state': fields[0],
                   'cpu_ticks': int(fields[11]) + int(fields[12])}
            try:
                row['io'] = {key: int(value) for key, value in
                             (line.split(':', 1) for line in (path / 'io').read_text().splitlines())}
            except PermissionError:
                denied += 1
                row['io_error'] = 'permission denied'
            if member_pids is not None:
                row['in_broker_scope'] = pid in member_pids
            # Inspect threads as well as leaders; QEMU I/O threads can block
            # while its main thread remains runnable or interruptible.
            for task in (path / 'task').iterdir():
                try:
                    t = (task / 'stat').read_text()
                    if t.rpartition(')')[2].split()[0] == 'D':
                        blocked.append({'pid': pid, 'tid': int(task.name), 'comm': row['comm'],
                                        'thread': t.rpartition(')')[0].split('(', 1)[1],
                                        'wchan': (task / 'wchan').read_text().strip(),
                                        **({'in_broker_scope': row['in_broker_scope']} if member_pids is not None else {})})
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except PermissionError:
                    denied += 1
            if int((path / 'stat').read_text().rpartition(')')[2].split()[19]) == start:
                rows[f'{pid}:{start}'] = row
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            denied += 1
    return rows, blocked, denied


class Activity:
    def __init__(self):
        self.previous = None

    def sample(self, proc_root=Path('/proc'), member_pids=None):
        now = time.monotonic_ns()
        disks = disk_snapshot()
        processes, blocked, denied = process_snapshot(proc_root, member_pids)
        pressure = pressure_set(proc_root / 'pressure')
        result = {'monotonic_ns': now, 'pressure': pressure, 'disk_rates': [],
                  'top_process_io': [], 'top_process_cpu': [], 'top_process_logical_io': [],
                  'top_broker_io': [],
                  'blocked_thread_count': len(blocked), 'blocked_threads': blocked[:24],
                  'permission_denied_count': denied, 'process_count': len(processes),
                  'interval_seconds': None, 'matched_process_count': 0}
        if self.previous is not None:
            before, old_disks, old_processes = self.previous
            elapsed = (now - before) / 1e9
            result['interval_seconds'] = elapsed
            result['disk_rates'] = disk_rates(old_disks, disks, elapsed)
            rows = []
            for key, p in processes.items():
                old = old_processes.get(key)
                if old is None:
                    continue
                result['matched_process_count'] += 1
                row = {k: v for k, v in p.items() if k not in ('io', 'cpu_ticks')}
                row['cpu_percent'] = (p['cpu_ticks'] - old['cpu_ticks']) / os.sysconf('SC_CLK_TCK') / elapsed * 100
                if 'io' in p and 'io' in old:
                    delta = {k: p['io'][k] - old['io'][k] for k in p['io'].keys() & old['io'].keys()}
                    if all(delta.get(k, -1) >= 0 for k in ('read_bytes', 'write_bytes', 'rchar', 'wchar')):
                        row.update({k + '_s': v / elapsed for k, v in delta.items()})
                rows.append(row)
            result['top_process_io'] = sorted((r for r in rows if r.get('read_bytes_s', 0) + r.get('write_bytes_s', 0) > 0),
                                              key=lambda r: r['read_bytes_s'] + r['write_bytes_s'], reverse=True)[:12]
            result['top_process_logical_io'] = sorted((r for r in rows if r.get('rchar_s', 0) + r.get('wchar_s', 0) > 0),
                                                      key=lambda r: r['rchar_s'] + r['wchar_s'], reverse=True)[:12]
            result['top_broker_io'] = sorted((r for r in rows if r.get('in_broker_scope') and r.get('read_bytes_s', 0) + r.get('write_bytes_s', 0) > 0),
                                             key=lambda r: r['read_bytes_s'] + r['write_bytes_s'], reverse=True)[:12]
            result['top_process_cpu'] = sorted((r for r in rows if r['cpu_percent'] > 0), key=lambda r: r['cpu_percent'], reverse=True)[:12]
        self.previous = now, disks, processes
        result['collection_seconds'] = (time.monotonic_ns() - now) / 1e9
        return result


activity = Activity()

def snapshot():
    rows = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            raw = (entry / 'status').read_text().splitlines()
            fields = dict(line.split(':', 1) for line in raw if ':' in line)
            if 'VmRSS' not in fields:
                continue
            row = {'pid': int(entry.name), 'ppid': int(fields['PPid']),
                   'comm': fields['Name'].strip()}
            for name in ('VmRSS', 'VmHWM', 'RssAnon', 'RssFile', 'RssShmem', 'VmSwap'):
                if name in fields:
                    row[name] = int(fields[name].split()[0])
            try:
                row['exe'] = str((entry / 'exe').readlink())
            except (FileNotFoundError, PermissionError) as exc:
                row['exe_error'] = type(exc).__name__
            rows.append(row)
        except (FileNotFoundError, ProcessLookupError):
            continue
    groups = {}
    for row in rows:
        group = groups.setdefault(row['comm'], {'count': 0, 'rss_kib': 0, 'anon_kib': 0})
        group['count'] += 1
        group['rss_kib'] += row['VmRSS']
        group['anon_kib'] += row.get('RssAnon', 0)
    vm = counters(Path('/proc/vmstat'))
    return {'time_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns(),
            'meminfo_kib': memory_fields(Path('/proc/meminfo')),
            'vmstat': {key: vm[key] for key in ('oom_kill', 'pswpin', 'pswpout', 'pgmajfault') if key in vm},
            'pressure': pressure_observation(Path('/proc/pressure/memory')),
            'activity': {**activity.sample(), 'cgroup_root': cgroup_io_snapshot(Path('/sys/fs/cgroup'))},
            'process_count': len(rows),
            'top_rss': sorted(rows, key=lambda row: row['VmRSS'], reverse=True)[:12],
            'top_groups_rss': dict(sorted(groups.items(), key=lambda item: item[1]['rss_kib'], reverse=True)[:12])}


def main():
    port, interval, timeout = sys.argv[1:]
    interval, timeout = float(interval), float(timeout)
    if not 0 < interval <= timeout:
        raise ValueError('invalid memory observation cadence')
    deadline = time.monotonic() + timeout
    path = Path('/dev/virtio-ports') / port
    while not path.exists():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('memory observation port unavailable')
        time.sleep(min(interval, remaining))
    with path.open('wb', buffering=0) as stream:
        while True:
            started = time.monotonic()
            data = json.dumps(snapshot(), separators=(',', ':')).encode() + b'\n'
            view = memoryview(data)
            while view:
                count = stream.write(view)
                if not count:
                    raise OSError('guest memory telemetry write failed')
                view = view[count:]
            time.sleep(max(0, interval - (time.monotonic() - started)))


if __name__ == '__main__':
    main()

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

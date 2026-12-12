#!/usr/bin/env python3
"""Measure an explicitly chosen resource scope while a command executes.

CPU is the supplied cgroup's hierarchical usage; RX is the supplied network
namespace/interface; device sectors written are host block-device writes,
not NAND writes. Disk occupation is sampled, not an exact continuous maximum.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def counter_fields(path):
    return dict(line.split() for line in path.read_text().splitlines())


def snapshot(storage, cpu_stat, net_dev, interface, block_stat):
    cpu = int(counter_fields(cpu_stat)['usage_usec'])
    rows = [line.partition(':') for line in net_dev.read_text().splitlines() if ':' in line]
    selected = [fields.split() for name, _, fields in rows if name.strip() == interface]
    if len(selected) != 1 or len(selected[0]) != 16:
        raise ValueError('network interface not uniquely present in supplied namespace')
    disk = block_stat.read_text().split()
    if len(disk) < 11:
        raise ValueError('invalid Linux block device statistics')
    fs = os.statvfs(storage)
    values = {'cpu_usage_usec': cpu, 'network_rx_bytes': int(selected[0][0]),
              'host_block_write_bytes': int(disk[6]) * 512,
              'occupied_bytes': (fs.f_blocks - fs.f_bfree) * fs.f_frsize,
              'available_bytes': fs.f_bavail * fs.f_frsize}
    if any(value < 0 for value in values.values()):
        raise ValueError('invalid negative resource counter')
    return values


def summarize(first, last, peak, samples, wall_seconds):
    keys = ('cpu_usage_usec', 'network_rx_bytes', 'host_block_write_bytes')
    differences = {key: last[key] - first[key] for key in keys}
    if any(value < 0 for value in differences.values()):
        raise RuntimeError('resource counter reset during measurement')
    return {**differences, 'sampled_peak_occupied_bytes': peak,
            'sampled_peak_increase_bytes': peak - first['occupied_bytes'],
            'final_occupied_bytes': last['occupied_bytes'], 'samples': samples,
            'wall_seconds': wall_seconds, 'physical_nand_write_bytes': None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--storage', type=Path, required=True)
    parser.add_argument('--cpu-stat', type=Path, required=True)
    parser.add_argument('--net-dev', type=Path, required=True)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--block-stat', type=Path, required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('an explicit command is required after --')
    controls = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']
    interval = controls['progress_interval_seconds']
    if type(interval) is not int or interval <= 0:
        raise ValueError('invalid resource measurement interval')
    paths = (args.storage, args.cpu_stat, args.net_dev, args.block_stat)
    def signatures():
        return [(p.stat().st_dev, p.stat().st_ino) for p in paths]
    scope = signatures()
    def observe():
        if signatures() != scope:
            raise RuntimeError('resource counter scope changed')
        return snapshot(args.storage, args.cpu_stat, args.net_dev, args.interface, args.block_stat)
    started = time.monotonic()
    first = observe()
    peak = first['occupied_bytes']
    samples = 1
    process = subprocess.Popen(command)
    try:
        while process.poll() is None:
            try:
                process.wait(timeout=interval)
            except subprocess.TimeoutExpired:
                current = observe()
                peak = max(peak, current['occupied_bytes'])
                samples += 1
        last = observe()
        peak = max(peak, last['occupied_bytes'])
        samples += 1
        result = summarize(first, last, peak, samples, time.monotonic() - started)
        print(json.dumps({'scope': {k: str(v) for k, v in vars(args).items() if k != 'command'},
                          'exit_status': process.returncode, 'metrics': result}, indent=2))
        return process.returncode
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=controls['timeout_seconds'])


if __name__ == '__main__':
    sys.exit(main())

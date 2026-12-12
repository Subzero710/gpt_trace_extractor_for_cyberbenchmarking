from pathlib import Path
import pytest
from measure_resource_run import snapshot, summarize


def test_scope_counters_and_units(tmp_path):
    cpu = tmp_path / 'cpu.stat'
    net = tmp_path / 'net.dev'
    block = tmp_path / 'stat'
    cpu.write_text('usage_usec 125000\nuser_usec 100000\n')
    net.write_text('Inter-| Receive | Transmit\n eth0: 42 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
    block.write_text('0 0 0 0 0 0 9 0 0 0 0\n')
    row = snapshot(tmp_path, cpu, net, 'eth0', block)
    assert row['cpu_usage_usec'] == 125000
    assert row['network_rx_bytes'] == 42
    assert row['host_block_write_bytes'] == 9 * 512
    assert row['occupied_bytes'] >= 0
    with pytest.raises(ValueError, match='not uniquely present'):
        snapshot(tmp_path, cpu, net, 'unknown', block)


def test_no_counter_reset_or_nand_claim():
    first = {'cpu_usage_usec': 10, 'network_rx_bytes': 20, 'host_block_write_bytes': 30, 'occupied_bytes': 100}
    last = {**first, 'network_rx_bytes': 25, 'occupied_bytes': 101}
    row = summarize(first, last, 110, 3, 1)
    assert row['network_rx_bytes'] == 5
    assert row['sampled_peak_increase_bytes'] == 10
    assert row['physical_nand_write_bytes'] is None
    with pytest.raises(RuntimeError, match='reset'):
        summarize(first, {**last, 'network_rx_bytes': 0}, 110, 3, 1)

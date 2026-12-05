"""Kernel contract, isolated APT transaction and boot admission."""
from __future__ import annotations

import importlib.util
import json
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "infra/workstation/image"
sys.path.insert(0, str(IMAGE))
import guest_build as guest


def policy():
    return guest.kernel_policy(tomllib.loads((ROOT / "config/preparation.toml").read_text())["golden_kernel"])


def load_builder():
    spec = importlib.util.spec_from_file_location("golden_kernel_test_builder", IMAGE / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def kernel_state(tmp_path, monkeypatch):
    contract = policy()
    stamp = tmp_path / "kernel-checkpoint.json"
    boot = tmp_path / "boot_id"
    boot.write_text("11111111-1111-1111-1111-111111111111\n")
    state = SimpleNamespace(release="old-kernel", installed=False, installs=0,
                            stamp=stamp, boot=boot, policy=contract)
    monkeypatch.setattr(guest, "KERNEL_CHECKPOINT", stamp)
    monkeypatch.setattr(guest, "BOOT_ID", boot)
    monkeypatch.setattr(guest, "_provision_contract", lambda: {"kernel": contract})
    monkeypatch.setattr(guest, "input_identity", lambda: {"build_input_sha256": "a" * 64})
    monkeypatch.setattr(guest, "safe", lambda path: path)
    monkeypatch.setattr(guest, "atomic_json", lambda path, value: path.write_text(json.dumps(value)))
    monkeypatch.setattr(guest, "os", SimpleNamespace(uname=lambda: SimpleNamespace(release=state.release)))

    def install(p, c):
        assert p == contract and c["kernel"] == contract
        state.installed = True
        state.installs += 1

    def output(*args):
        assert args == ("dpkg-query", "-W", "-f=${Status}\t${Version}", guest.kernel_package(contract))
        return "install ok installed\t" + contract["version"] if state.installed else "not-installed"

    monkeypatch.setattr(guest, "_install_kernel", install)
    monkeypatch.setattr(guest, "output", output)
    return state


def test_kernel_install_requests_reboot_and_resumes_once(kernel_state):
    state = kernel_state
    with pytest.raises(SystemExit) as reboot:
        guest.kernel()
    assert reboot.value.code == guest.KERNEL_REBOOT_REQUIRED
    assert state.installs == 1 and state.stamp.exists()
    with pytest.raises(SystemExit) as retry:
        guest.kernel()
    assert retry.value.code == guest.KERNEL_REBOOT_REQUIRED and state.installs == 1
    state.boot.write_text("22222222-2222-2222-2222-222222222222\n")
    state.release = state.policy["release"]
    guest.kernel()
    guest.require_running_kernel()
    assert state.installs == 1


def test_old_kernel_after_reboot_is_rejected(kernel_state):
    state = kernel_state
    with pytest.raises(SystemExit):
        guest.kernel()
    state.boot.write_text("22222222-2222-2222-2222-222222222222\n")
    with pytest.raises(ValueError, match="reboot did not select"):
        guest.kernel()
    assert state.installs == 1


def test_changed_kernel_checkpoint_is_rejected(kernel_state):
    state = kernel_state
    with pytest.raises(SystemExit):
        guest.kernel()
    record = json.loads(state.stamp.read_text())
    record["kernel"]["version"] = "invalid"
    state.stamp.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="checkpoint differs"):
        guest.kernel()
    assert state.installs == 1


def test_missing_installed_kernel_is_rejected_even_if_release_matches(kernel_state):
    state = kernel_state
    with pytest.raises(SystemExit):
        guest.kernel()
    state.release = state.policy["release"]
    state.installed = False
    with pytest.raises(ValueError, match="installed Golden kernel"):
        guest.kernel()
    with pytest.raises(ValueError, match="installed Golden kernel"):
        guest.require_running_kernel()


def test_kernel_evidence_requires_release_and_package_version():
    p = policy()
    package = guest.kernel_package(p)
    raw = (package + " " + p["version"] + "\n").encode()
    guest.validate_kernel_evidence(p, p["release"], raw)
    with pytest.raises(ValueError, match="did not boot"):
        guest.validate_kernel_evidence(p, "old-kernel", raw)
    with pytest.raises(ValueError, match="inventory lacks"):
        guest.validate_kernel_evidence(p, p["release"], b"linux-image-amd64 other\n")


def test_policy_rejects_mismatched_release_version():
    p = policy()
    p["version"] = "1.2.3-1kali1"
    with pytest.raises(ValueError, match="kernel contract"):
        guest.kernel_policy(p)


def test_kernel_transaction_uses_explicit_signed_sources_and_no_removal(tmp_path, monkeypatch):
    from contextlib import nullcontext

    p = policy()
    contract = {"apt_suite": "kali-last-snapshot", "apt_network_retries": 3}
    acquired = []
    installed = []
    monkeypatch.setattr(guest.tempfile, "TemporaryDirectory", lambda **kw: nullcontext(str(tmp_path)))
    monkeypatch.setattr(guest, "safe", lambda path: path)
    monkeypatch.setattr(guest, "atomic_bytes", lambda path, raw, mode: path.write_bytes(raw))
    monkeypatch.setattr(guest, "_verify_installed_kernel", lambda value: None)
    monkeypatch.setattr(guest, "_apt_acquire", lambda *args: acquired.append(args))
    monkeypatch.setattr(guest, "_apt_install", lambda *args, **kw: installed.append((args, kw)))
    guest._install_kernel(p, contract)
    sources = (tmp_path / "sources.list").read_text().splitlines()
    assert len(sources) == 2
    assert all("signed-by=/usr/share/keyrings/kali-archive-keyring.gpg" in s for s in sources)
    assert contract["apt_suite"] in sources[0] and p["suite"] in sources[1]
    assert len(acquired) == 2 and acquired[0][-1] == "update"
    pin = guest.kernel_package(p) + "=" + p["version"]
    assert acquired[1][-1] == pin and "--no-remove" in acquired[1]
    assert len(installed) == 1 and installed[0][0] == (pin,)
    assert "--no-remove" in installed[0][1]["options"]
    assert "APT::Get::AllowUnauthenticated=false" in installed[0][1]["options"]
    assert "APT::Default-Release=" + contract["apt_suite"] in installed[0][1]["options"]


def test_kernel_is_in_guest_identity_and_precedes_9p_mount():
    b = load_builder()
    assert b.guest_installation_contract()["kernel"] == policy()
    script = b.firstboot_script()
    assert script.index("guest_build.py kernel") < script.index("STEP=cache-mount")
    assert str(guest.KERNEL_REBOOT_REQUIRED) in script
    assert "systemctl reboot --no-block" in script

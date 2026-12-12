import hashlib

import pytest
import build_local_templates as builder


def test_completed_image_is_shared_not_copied(tmp_path):
    donor = tmp_path / 'old.qcow2'
    donor.write_bytes(b'verified image')
    donor.chmod(0o444)
    new = tmp_path / 'new.qcow2'
    sha = hashlib.sha256(donor.read_bytes()).hexdigest()
    builder._link_completed_common(donor, new, sha)
    assert new.samefile(donor)
    assert builder.physical_bytes([donor, new]) == donor.stat().st_blocks * 512
    with pytest.raises(RuntimeError, match='mutation of a shared image'):
        builder._require_private_image(new)
    assert donor.read_bytes() == b'verified image'


def test_link_rejects_mutable_or_wrong_image(tmp_path):
    donor = tmp_path / 'donor.qcow2'
    donor.write_bytes(b'wrong image')
    new = tmp_path / 'new.qcow2'
    with pytest.raises(ValueError):
        builder._link_completed_common(donor, new, None)
    donor.chmod(0o444)
    with pytest.raises(RuntimeError, match='verified identity'):
        builder._link_completed_common(donor, new, hashlib.sha256(b'other').hexdigest())
    assert not new.exists()


def test_changed_common_allocates_delta_and_shares_complete_ancestry(tmp_path):
    import json
    import os
    from pathlib import Path
    from gpt_trace_transport.local_templates import template_chain_layout
    from workstation_broker.templates import TemplateRegistry

    def seal(path, parent):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'format': 'qcow2', 'backing-filename-format': 'qcow2',
                                    'backing-filename': parent}))
        path.chmod(0o444)
        return path

    def info(path):
        return json.loads(path.read_bytes())

    def create(path, parent):
        path.write_text(json.dumps({'format': 'qcow2', 'backing-filename-format': 'qcow2',
                                    'backing-filename': os.path.relpath(parent, path.parent)}))

    golden = seal(tmp_path / 'golden.qcow2', None)
    donor = seal(tmp_path / 'old/common.qcow2', str(golden))
    old_hash = builder.digest(donor)
    new = tmp_path / 'new/common.qcow2'
    new.parent.mkdir()
    builder._import_completed_common(donor, new, old_hash, exact=False, base=golden,
                                     image_info=info, create=create)
    parent = new.parent / 'common-parent/common.qcow2'
    assert parent.samefile(donor) and not new.samefile(donor)
    assert builder.digest(donor) == old_hash
    new.chmod(0o444)
    next_image = tmp_path / 'third/common.qcow2'
    next_image.parent.mkdir()
    builder._import_completed_common(new, next_image, builder.digest(new), exact=True,
                                     base=golden, image_info=info, create=lambda *_: pytest.fail('copied image'))
    assert new.samefile(next_image)
    assert (next_image.parent / 'common-parent/common.qcow2').samefile(donor)
    repo = seal(next_image.parent / 'repos/repo.qcow2', '../common.qcow2')
    layers = [repo, *builder._common_chain(next_image, golden, info)]
    chain = [{'path': str(path) if path == golden else path.relative_to(next_image.parent).as_posix(),
              'sha256': builder.digest(path)} for path in layers]
    template_chain_layout(chain)
    registry = TemplateRegistry(tmp_path, golden, info)
    assert registry._verify_chain(next_image.parent, chain) == layers
    # Rename the generation, as the real builder does before activation.
    relocated = tmp_path / 'generation'
    next_image.parent.rename(relocated)
    assert registry._verify_chain(relocated, chain)[-1] == golden
    parent.chmod(0o644)
    with pytest.raises(ValueError, match='mutable'):
        registry._verify_chain(relocated, chain)


def test_warm_cache_adopts_existing_then_reuses_canonical_without_discarding_old_context(tmp_path):
    from pathlib import Path
    size = builder.warm_cache_gib(512) * 1024**3
    def info(path):
        return {'format': 'qcow2', 'virtual-size': size}
    calls = []
    def command(*args):
        calls.append(args)
        assert args[1] == 'check'
    old = tmp_path / 'historical.qcow2'
    old.write_bytes(b'old compiled data')
    old.chmod(0o600)
    inode = old.stat().st_ino
    shared = builder.shared_warm_cache_volume(tmp_path, old, 512, command=command, image_info=info)
    assert shared.stat().st_ino == inode and not old.exists()
    assert builder.shared_warm_cache_volume(tmp_path, tmp_path / 'absent.qcow2', 512, command=command, image_info=info) == shared
    other = tmp_path / 'other.qcow2'
    other.write_bytes(b'unique historical computation')
    other.chmod(0o600)
    assert builder.shared_warm_cache_volume(tmp_path, other, 512, command=command, image_info=info) == other
    assert len(calls) == 1 and shared.read_bytes() == b'old compiled data'


def test_real_qcow2_delta_keeps_original_guest_bytes(tmp_path):
    import json
    import shutil
    import subprocess
    import os
    from pathlib import Path
    if not shutil.which('qemu-img') or not shutil.which('qemu-io'):
        pytest.skip('QEMU image tools unavailable')
    def command(*args):
        return subprocess.check_output(args)
    def info(path):
        return json.loads(command('qemu-img', 'info', '--output=json', str(path)))
    def create(path, parent):
        subprocess.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', os.path.relpath(parent, path.parent), path.name], cwd=path.parent, check=True)
    golden = tmp_path / 'golden.qcow2'
    command('qemu-img', 'create', '-f', 'qcow2', str(golden), '4M')
    golden.chmod(0o444)
    donor = tmp_path / 'old/common.qcow2'
    donor.parent.mkdir()
    command('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(golden), str(donor))
    command('qemu-io', '-f', 'qcow2', '-c', 'write -P 0xab 0 4096', str(donor))
    donor.chmod(0o444)
    before = builder.digest(donor)
    new = tmp_path / 'new/common.qcow2'
    new.parent.mkdir()
    builder._import_completed_common(donor, new, before, exact=False, base=golden, image_info=info, create=create)
    command('qemu-img', 'compare', str(donor), str(new))
    command('qemu-io', '-f', 'qcow2', '-c', 'write -P 0xcd 4096 4096', str(new))
    assert builder.digest(donor) == before
    command('qemu-io', '-r', '-f', 'qcow2', '-c', 'read -P 0xab 0 4096', str(new))
    assert (new.parent / 'common-parent/common.qcow2').samefile(donor)

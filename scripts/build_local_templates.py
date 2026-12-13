#!/usr/bin/env python3
# GPT_TRACE_PERSISTENT_TEMPLATE_RESUME_V1
"""Sequential local execution host builder; invoked only by the authenticated preparation job."""
from __future__ import annotations

def _versioned_host_subprocess_timeout():
    import tomllib
    from pathlib import Path
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned host subprocess deadline')
    with policy.open('rb') as stream:
        controls = tomllib.load(stream)['acquisition']
    value = controls['timeout_seconds']
    if type(value) is not int or not 1 <= value <= 180:
        raise RuntimeError('invalid versioned host subprocess deadline')
    return value



import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shutil
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from pathlib import Path
from urllib.parse import urlparse, quote

from gpt_trace_transport.resource_inventory import physical_bytes

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r"[0-9a-f]{64}\Z")


def configured_base_image():
    config_path = ROOT / "config/distributed.toml"
    with config_path.open("rb") as stream:
        config = tomllib.load(stream)
    value = config.get("paths", {}).get("base_image")
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise RuntimeError("config/distributed.toml paths.base_image must be an absolute path")
    return Path(value)


BASE = configured_base_image()
TEMPLATES = BASE.parent / "templates"
GUEST = ROOT / "apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/guest_runtime.py"
PINS = ROOT / "apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/pins.json"


def _preparation_controls():
    path = ROOT / "config/preparation.toml"
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("missing versioned preparation controls")
    with path.open("rb") as stream:
        payload = tomllib.load(stream)
    build = payload.get("build")
    required = {"virtual_disk_gib", "memory_min_mb", "memory_cap_mb", "vcpu_cap", "golden_memory_mb", "golden_vcpus", "swap_gib", "free_space_gib", "root_min_gib", "golden_qcow2_copy_mib", "golden_compare_stall_timeout_seconds", "template_payload_batch_mib", "template_payload_batch_members"}
    if not isinstance(build, dict) or set(build) != required:
        raise RuntimeError("preparation controls have missing or unknown fields")
    if any(type(build[name]) is not int or build[name] <= 0 for name in required):
        raise RuntimeError("preparation controls must be positive integers")
    bootstrap=payload.get("bootstrap")
    if (not isinstance(bootstrap,dict) or set(bootstrap)!={"miniconda_archive","miniconda_sha256"}
            or not isinstance(bootstrap["miniconda_archive"],str) or not bootstrap["miniconda_archive"]
            or SHA.fullmatch(str(bootstrap["miniconda_sha256"])) is None):
        raise RuntimeError("preparation bootstrap pins are invalid")
    return build,bootstrap


_CONTROLS,_BOOTSTRAP = _preparation_controls()
MINICONDA=_BOOTSTRAP["miniconda_archive"]
MINICONDA_SHA256=_BOOTSTRAP["miniconda_sha256"]
VIRTUAL_GIB = int(_CONTROLS["virtual_disk_gib"])
MEMORY_MIN_MB = int(_CONTROLS["memory_min_mb"])
MEMORY_CAP_MB = int(_CONTROLS["memory_cap_mb"])
VCPU_CAP = int(_CONTROLS["vcpu_cap"])
FREE_SPACE_GIB = int(_CONTROLS["free_space_gib"])
ROOT_MIN_GIB = int(_CONTROLS["root_min_gib"])


def qemu_system_binary():
    provenance=BASE.with_suffix(".provenance.json")
    if provenance.is_symlink() or not provenance.is_file():
        raise RuntimeError("verified Kali golden provenance is required")
    value=json.loads(provenance.read_bytes()).get("architecture")
    mapping={"x86_64":"qemu-system-x86_64","aarch64":"qemu-system-aarch64"}
    executable=mapping.get(value)
    if executable is None:
        raise RuntimeError("unsupported verified Kali architecture: "+str(value))
    return executable


COMMON_COMPLETION = "/opt/swe-gym-lite/common-template-complete.json"
COMMON_INPUTS_COMPLETION = "/opt/swe-gym-lite/common-inputs-complete.json"
COMMON_BOOTSTRAP_COMPLETION = "/opt/swe-gym-lite/common-bootstrap-complete.json"
REPO_COMPLETION = "/opt/swe-gym-lite/repository-template-complete.json"
TASK_COMPLETION = "/opt/swe-gym-task/build-complete.json"
RESOLVER_COMPLETION = "/opt/swe-gym-os-resolver-complete.json"
TASK_RUNTIME_SCHEMA = 10


class RecoverableBuildError(RuntimeError):
    """A transient failure with a verified, pinned build checkpoint on disk."""


def _owned_tree(path):
    """Reject links and non-root-owned files before recursively deleting a stage."""
    path = Path(path)
    for item in (path, *path.rglob("*")):
        stat = item.lstat()
        if item.is_symlink() or stat.st_uid != 0 or stat.st_mode & 0o022:
            raise RuntimeError("unsafe build cleanup target, preserving: " + str(item))
    return path


def _discard(path):
    path = Path(path)
    if path.suffix == ".qcow2":
        raise RuntimeError("QCOW2 volume deletion is forbidden outside make throw_volumes: " + str(path))
    if path.is_symlink():
        raise RuntimeError("unsafe disposable path: " + str(path))
    if path.is_dir():
        owned = _owned_tree(path)
        if any(item.suffix == '.qcow2' for item in owned.rglob('*')):
            raise RuntimeError('image-containing tree requires explicit retirement evidence: ' + str(path))
        shutil.rmtree(owned)
    elif path.exists():
        from gpt_trace_transport.local_templates import safe
        safe(path)
        path.unlink()


def _transient_failure(exc):
    value = str(exc)
    return re.search(r"IncompleteRead|Connection broken|Connection reset|"
                     r"ReadTimeout|ConnectTimeout|RemoteDisconnected|"
                     r"Temporary failure in name resolution|HTTP (?:429|50[0234])|"
                     r"ChunkedEncodingError|Max retries exceeded|timed out|"
                     r"host free-space safety margin reached|No space left on device|"
                     r"Resource temporarily unavailable",
                     value, re.I) is not None


def _purge_apt_partial(stage):
    """Remove ONLY the untrusted APT download scratch from a trusted stage.

    libguestfs copies this guest-created directory with its original _apt UID;
    unlike completed artifacts it is not a trusted build input. Never follow
    symlinks, cross mounts, or relax the ownership rules for anything else.
    """
    stage = Path(stage)
    package_dir = stage / "os" / "swe-gym-os"
    for ancestor in (stage, stage / "os", package_dir):
        if ancestor.is_symlink():
            raise RuntimeError("unsafe APT scratch ancestor: " + str(ancestor))
        if not ancestor.exists():
            return
        info = ancestor.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                info.st_mode & 0o022 or ancestor.is_mount()):
            raise RuntimeError("unsafe APT scratch ancestor: " + str(ancestor))
    partial = package_dir / "partial"
    if partial.is_symlink():
        raise RuntimeError("unsafe APT scratch symlink: " + str(partial))
    if partial.exists():
        if not partial.is_dir() or partial.is_mount():
            raise RuntimeError("unsafe APT scratch directory: " + str(partial))
        for item in partial.rglob("*"):
            mode = item.lstat().st_mode
            if (item.is_symlink() or item.is_mount() or
                    not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
                raise RuntimeError("unsafe APT scratch entry: " + str(item))
        # No resolved .deb, manifest, QCOW2 or checkpoint lives in partial.
        shutil.rmtree(partial)

    # APT_AUXFILES_CLEANUP_V1: libguestfs copies this EMPTY runtime directory
    # with the original _apt UID. Remove only this exact path after validating
    # all its ancestors, its owner, and its emptiness. Never relax _owned_tree.
    empty_lists = package_dir / "empty-lists"
    if empty_lists.is_symlink():
        raise RuntimeError("unsafe APT empty-lists symlink: " + str(empty_lists))
    if not empty_lists.exists():
        return
    lists_info = empty_lists.lstat()
    if (not stat.S_ISDIR(lists_info.st_mode) or lists_info.st_uid != 0 or
            lists_info.st_mode & 0o022 or empty_lists.is_mount()):
        raise RuntimeError("unsafe APT empty-lists parent: " + str(empty_lists))
    auxfiles = empty_lists / "auxfiles"
    if auxfiles.is_symlink():
        raise RuntimeError("unsafe APT auxfiles symlink: " + str(auxfiles))
    if not auxfiles.exists():
        return
    import pwd
    apt_uid = pwd.getpwnam("_apt").pw_uid
    info = auxfiles.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, apt_uid) or
            info.st_mode & 0o022 or auxfiles.is_mount()):
        raise RuntimeError("unsafe APT auxfiles directory: " + str(auxfiles))
    if any(auxfiles.iterdir()):
        raise RuntimeError("nonempty APT auxfiles, preserving: " + str(auxfiles))
    auxfiles.rmdir()


def _compatibility_matches(left, right):
    from gpt_trace_transport.local_templates import compatible_template_identity
    try:
        return compatible_template_identity(left, right)
    except (ValueError, TypeError):
        return False


def _stage_score(path):
    """Prefer the stage containing the most already-validated expensive work."""
    common = path / "common.qcow2"
    common_bytes = common.stat().st_blocks * 512 if common.is_file() else 0
    checkpoints = path / ".checkpoints"
    task_count = len(list(checkpoints.glob("task-*.json"))) if checkpoints.is_dir() else 0
    source_count = len(list(checkpoints.glob("source-*.json"))) if checkpoints.is_dir() else 0
    repo_count = len(list((path / "repos").glob("*.qcow2"))) if (path / "repos").is_dir() else 0
    sealed = int((path / "local-validation.json").is_file())
    # Any repo image implies a completed common.  Otherwise preserve the stage
    # with the most common-QCOW2 work, because task/source checkpoints can be
    # imported independently from every other compatible donor below.
    return (sealed, repo_count, common_bytes, task_count, source_count, path.stat().st_mtime_ns)


def _compatible_stage_candidates(target_root, staged, identity):
    candidates = []
    for old in target_root.glob(".build-*"):
        if old == staged or old.is_symlink() or not old.is_dir():
            continue
        record = old / "build-identity.json"
        if not record.is_file() or record.is_symlink():
            continue
        try:
            previous = json.loads(record.read_bytes())
        except (OSError, ValueError):
            continue
        if _compatibility_matches(previous.get("compatibility"), identity["compatibility"]):
            candidates.append(old)
    return candidates


def _sealed_generation_donors(target_root, identity):
    """Admit only independently sealed generations with the same template ABI."""
    from gpt_trace_transport.local_templates import safe, verify_local_validation
    root = target_root / 'generations'
    if not root.exists():
        return []
    safe(root, directory=True)
    result = []
    for folder in sorted(root.iterdir()):
        if not SHA.fullmatch(folder.name):
            raise RuntimeError('unexpected local template generation name: ' + folder.name)
        safe(folder, directory=True, immutable=True)
        record = folder / 'build-identity.json'
        if not record.exists():
            continue
        prior = json.loads(safe(record, immutable=True).read_bytes())
        if not _compatibility_matches(prior.get('compatibility'), identity['compatibility']):
            continue
        manifest = json.loads(safe(folder / 'manifest.json', immutable=True).read_bytes())
        if manifest.get('generation') != folder.name:
            raise RuntimeError('sealed donor generation identity differs')
        validation = verify_local_validation(folder, manifest, expected=identity['compatibility'], complete=False)
        if validation['files'].get('build-identity.json') != {'sha256': digest(record), 'size': record.stat().st_size}:
            raise RuntimeError('sealed donor build identity differs')
        result.append(folder)
    return result


def _common_chain(image, base, image_info, *, immutable=True):
    """Validate the self-contained relative parent layout of a common image."""
    from gpt_trace_transport.local_templates import COMMON_PARENT, COMMON_IMAGE, safe
    image, base = Path(image).absolute(), Path(base).absolute()
    layers, seen = [], set()
    while True:
        path = safe(image, immutable=immutable or bool(layers))
        inode = (path.stat().st_dev, path.stat().st_ino)
        if inode in seen:
            raise RuntimeError('cyclic common backing chain')
        seen.add(inode)
        layers.append(path)
        info = image_info(path)
        if (info.get('format') != 'qcow2'
                or info.get('format-specific', {}).get('data', {}).get('data-file')):
            raise RuntimeError('invalid common image format: ' + str(path))
        raw = info.get('backing-filename')
        if raw == str(base):
            golden = safe(base, immutable=True)
            if ((golden.stat().st_dev, golden.stat().st_ino) in seen
                    or info.get('backing-filename-format') != 'qcow2'
                    or Path(info.get('full-backing-filename', str(base))).resolve() != base.resolve()):
                raise RuntimeError('invalid common Golden backing')
            return [*layers, base]
        if raw != (Path(COMMON_PARENT) / COMMON_IMAGE).as_posix():
            raise RuntimeError('completed donor common has a different Golden backing or ancestry')
        image = path.parent / raw
        if (info.get('backing-filename-format') != 'qcow2'
                or Path(info.get('full-backing-filename', str(image))).resolve() != image.resolve()):
            raise RuntimeError('invalid common ancestor backing')


def _common_donor_layers(image, base, image_info):
    from gpt_trace_transport.local_templates import safe
    layers = _common_chain(image, base, image_info)
    validation_path = image.parent / 'local-validation.json'
    expected = None
    if validation_path.exists() or validation_path.is_symlink():
        expected = json.loads(safe(validation_path, immutable=True).read_bytes())['files']
    records = []
    for layer in layers[:-1]:
        sha = None
        if expected is not None:
            row = expected.get(layer.relative_to(image.parent).as_posix(), {})
            sha = row.get('sha256')
            if row.get('size') != layer.stat().st_size or not SHA.fullmatch(str(sha)):
                raise RuntimeError('sealed common ancestor inventory differs')
        records.append((layer, sha))
    return records


def _completed_common_candidate(candidates, identity, os_manifest, *, archive_provenance, completion_matches, guest_json, image_info):
    """Select a complete common without mutating any prior image or task backing."""
    from gpt_trace_transport.local_templates import safe
    native = load_module('swegym_completed_common_apt', GUEST.with_name('os_packages.py'))
    eligible = []
    for folder in candidates:
        prior = json.loads(safe(folder / 'build-identity.json', immutable=True).read_bytes())
        image = folder / 'common.qcow2'
        manifest_path = folder / 'os/swe-gym-os/manifest.json'
        if not image.is_file() or not manifest_path.is_file():
            continue
        if not SHA.fullmatch(str(prior.get('pool_inputs_sha256', ''))) or not SHA.fullmatch(str(prior.get('apt_inputs_sha256', ''))):
            continue
        previous = json.loads(safe(manifest_path, immutable=True).read_bytes())
        same = (prior['pool_inputs_sha256'] == identity['pool_inputs_sha256'] and
                os_replay_identity(previous) == os_replay_identity(os_manifest))
        if os_replay_identity(previous) != os_replay_identity(os_manifest) and native.additive_os_delta(previous, os_manifest) is None:
            continue
        if image.is_symlink() or image.stat().st_mode & 0o222:
            continue
        safe(image, immutable=True)
        marker = {'schema': 3, 'kind': 'common', 'template_abi': identity['compatibility']['template_abi'],
                  'source_fingerprint': identity['compatibility']['source_fingerprint'],
                  'pool_inputs_sha256': prior['pool_inputs_sha256']}
        if not completion_matches(image, COMMON_COMPLETION, marker):
            continue
        if guest_json(image, COMMON_INPUTS_COMPLETION) != {**marker, 'kind': 'common-inputs', 'apt_inputs_sha256': prior['apt_inputs_sha256']}:
            raise RuntimeError('completed donor common has different input proof')
        if guest_json(image, '/opt/swe-gym-lite/environment-cache-provenance.json') != archive_provenance:
            continue
        if os_replay_identity(guest_json(image, '/opt/swe-gym-lite/os-manifest.json')) != os_replay_identity(previous):
            raise RuntimeError('completed donor common has different installed OS proof')
        _common_donor_layers(image, BASE, image_info)
        expected_sha = None
        if (folder / 'local-validation.json').exists():
            validation = json.loads(safe(folder / 'local-validation.json', immutable=True).read_bytes())
            files = validation['files']
            relative = manifest_path.relative_to(folder).as_posix()
            if files.get(relative) != {'sha256': digest(manifest_path), 'size': manifest_path.stat().st_size}:
                raise RuntimeError('sealed donor OS manifest differs')
            entry = files.get('common.qcow2')
            if not isinstance(entry, dict) or entry.get('size') != image.stat().st_size or not SHA.fullmatch(str(entry.get('sha256', ''))):
                raise RuntimeError('sealed donor common byte inventory differs')
            expected_sha = entry['sha256']
        eligible.append((same, folder, prior, previous, expected_sha))
    if not eligible:
        return None
    return max(eligible, key=lambda row: (row[0], _stage_score(row[1])))


def _link_completed_common(source, destination, expected_sha):
    """Share an immutable completed image without creating another allocation."""
    from gpt_trace_transport.local_templates import safe, content_digests, sync_directory
    source = safe(source, immutable=True)
    before = source.stat()
    if expected_sha is not None and content_digests(source, ('sha256',), immutable=True)['sha256'] != expected_sha:
        raise RuntimeError('completed donor common bytes differ from verified identity')
    try:
        os.link(source, destination, follow_symlinks=False)
    except FileExistsError:
        if not safe(destination, immutable=True).samefile(source):
            raise RuntimeError('completed common import destination differs')
    current = safe(destination, immutable=True).stat()
    if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
        raise RuntimeError('completed donor common changed during publication')
    sync_directory(Path(destination).parent)


def _require_private_image(image):
    # Mutating a shared inode would invalidate every dependent generation.
    if image.stat().st_nlink != 1:
        raise RuntimeError('refusing mutation of a shared image: ' + str(image))


def _import_completed_common(source, destination, expected_sha, *, exact, base, image_info, create):
    """Link immutable donor layers; changes allocate a private QCOW2 delta only.

    All internal backing names are relative to the owning layer, so sealing,
    composing and renaming a generation do not invalidate its ancestry.
    """
    from gpt_trace_transport.local_templates import COMMON_PARENT, COMMON_IMAGE, safe, sync_directory
    from gpt_trace_transport.workspace import durable_file
    source, destination = Path(source).absolute(), Path(destination).absolute()
    layers = _common_donor_layers(source, base, image_info)
    root = destination.parent if exact else destination.parent / COMMON_PARENT
    for layer, sha in reversed(layers):
        target = root / layer.relative_to(source.parent)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        safe(target.parent, directory=True)
        if layer == source and expected_sha is not None:
            if sha is not None and sha != expected_sha:
                raise RuntimeError('completed common donor identity changed')
            sha = expected_sha
        _link_completed_common(layer, target, sha)
    # Persist all new directory entries before publishing a dependent image.
    for layer, _ in layers:
        path = (root / layer.relative_to(source.parent)).parent
        while path != destination.parent:
            sync_directory(path)
            path = path.parent
    sync_directory(destination.parent)
    if not exact:
        parent = root / COMMON_IMAGE
        # A partial image creation must never masquerade as an imported common.
        temporary = destination.with_name('.' + destination.name + '.delta-part')
        if temporary.exists() or temporary.is_symlink():
            safe(temporary)
            if temporary.stat().st_nlink != 1:
                raise RuntimeError('untrusted interrupted common delta')
            temporary.unlink()
            sync_directory(temporary.parent)
        create(temporary, parent)
        durable_file(temporary)
        _common_chain(temporary, base, image_info, immutable=False)
        if destination.exists() or destination.is_symlink():
            raise RuntimeError('common delta destination unexpectedly exists')
        os.rename(temporary, destination)
        sync_directory(destination.parent)
    _common_chain(destination, base, image_info, immutable=exact)


def _adopt_resumable_stage(target_root, staged, identity):
    candidates = _compatible_stage_candidates(target_root, staged, identity)
    if "pool_manifest_sha256" in identity:
        # A different acquisition can change the installed OS closure. Reuse
        # its validated task-source files, not the old common/overlay state.
        candidates = [candidate for candidate in candidates
                      if json.loads((candidate / "build-identity.json").read_bytes()).get("pool_manifest_sha256")
                      == identity["pool_manifest_sha256"]]
    if not candidates:
        return False
    # Keep one canonical stage.  Completed source/task artifacts from every
    # other compatible historical stage are imported lazily and validated below.
    old = max(candidates, key=_stage_score)
    _purge_apt_partial(old)
    os.rename(old, staged)
    # A sealed stage's build-identity is part of local-validation.json and must
    # never be rewritten before verification/publication. Mutable partial stages
    # may update this administrative record to the current schema.
    if not (staged / "local-validation.json").exists():
        atomic_json(staged / "build-identity.json", identity)
    print("adopted persistent resumable template stage: " + str(old) + " -> " + str(staged), flush=True)
    if len(candidates) > 1:
        print("compatible historical stages retained as resumable artifact donors", flush=True)
    return True


def prepared_setup_proof(item, cache_record):
    """Bind the network-isolated warm result to its exact reusable setup cache.

    This proves production of the cache, NOT a second offline replay. The
    replay belongs to validation tests rather than the normal fetch path.
    """
    sha = cache_record.get('sha256')
    if not isinstance(sha, str) or SHA.fullmatch(sha) is None:
        raise RuntimeError('unverified task setup cache identity')
    return {'schema': TASK_RUNTIME_SCHEMA, 'base_commit': item['base_commit'],
            'env_hash': item['env_hash'], 'setup_cache_sha256': sha,
            'network_isolated': True}


def guest_resources(*, metadata_worker_mb=None):
    available, = [int(line.split()[1]) // 1024
                  for line in Path('/proc/meminfo').read_text().splitlines()
                  if line.startswith('MemAvailable:')]
    memory_mib = MEMORY_MIN_MB
    if memory_mib > MEMORY_CAP_MB:
        raise RuntimeError('preparation memory minimum exceeds its configured cap')
    required = memory_mib
    if metadata_worker_mb is not None:
        if type(metadata_worker_mb) is not int or metadata_worker_mb < 1:
            raise RuntimeError('invalid concurrent Rust solver memory budget')
        required += metadata_worker_mb
    if available < required:
        raise RuntimeError(
            f'insufficient available memory for preparation: '
            f'available={available} MiB, required={required} MiB')
    cpus = os.cpu_count() or 1
    vcpus = max(1, min(VCPU_CAP, cpus))
    return memory_mib, vcpus


def warm_cache_gib(virtual_gib):
    return max(16, virtual_gib // 4)


def shared_warm_cache_volume(root, legacy, virtual_gib, *, command, image_info):
    """Use one persistent compiler/Pip cache with guest-enforced context keys.

    Adopt the matching historical cache by rename, never by copying its data.
    Other historical caches remain migration inputs, not new per-task outputs.
    """
    from gpt_trace_transport.local_templates import safe, sync_directory
    from gpt_trace_transport.workspace import durable_file
    root = safe(root, directory=True)
    path = root / 'task-warm-cache.qcow2'
    legacy = Path(legacy)
    size_gib = warm_cache_gib(virtual_gib)

    def verify(candidate):
        candidate = safe(candidate)
        info = image_info(candidate)
        if (info.get('format') != 'qcow2' or info.get('virtual-size') != size_gib * 1024**3
                or info.get('backing-filename') is not None
                or info.get('format-specific', {}).get('data', {}).get('data-file')
                or candidate.stat().st_mode & 0o077 or candidate.stat().st_nlink != 1):
            raise RuntimeError('invalid private warm-cache volume: ' + str(candidate))
        return candidate

    # Preserve the exact historical context until its unique cached work is
    # migrated. All newly allocated contexts share the canonical volume.
    if path.exists() or path.is_symlink():
        verify(path)
        if legacy.exists() or legacy.is_symlink():
            return verify(legacy)
        return path
    if legacy.exists() or legacy.is_symlink():
        verify(legacy)
        command('qemu-img', 'check', str(legacy))
        os.rename(legacy, path)
        sync_directory(root)
    else:
        temporary = path.with_name('.' + path.name + '.part')
        if temporary.exists() or temporary.is_symlink():
            safe(temporary)
            if temporary.stat().st_nlink != 1:
                raise RuntimeError('untrusted interrupted warm-cache allocation')
            temporary.unlink()
            sync_directory(root)
        command('qemu-img', 'create', '-f', 'qcow2', str(temporary), str(size_gib) + 'G')
        temporary.chmod(0o600)
        durable_file(temporary)
        verify(temporary)
        os.rename(temporary, path)
        sync_directory(root)
    return verify(path)



TASK_FAILURE_PREFIX = "GPTTRACE_TASK_FAILURE "


def task_boot_program(body, instance_id, scope):
    wrapped = "/usr/bin/python3 - <<'PY_GUEST'\ntry:\n"
    wrapped += "".join("    " + line + "\n" for line in body.splitlines())
    wrapped += ("except BaseException as exc:\n"
                "    import json\n"
                "    detail = getattr(exc, 'stderr', None)\n"
                "    if isinstance(detail, bytes): detail = detail.decode(errors='replace')\n"
                "    message = type(exc).__name__ + ': ' + str(exc)[:1000]\n"
                "    if hasattr(exc, 'recipe_context'):\n"
                "        message = type(exc).__name__ + ': ' + exc.recipe_context + '\\n' + exc.recipe_diagnostic[-1000:]\n"
                "        if exc.recipe_command is not None: message += '\\ncommand=' + repr(exc.recipe_command)[:1000]\n"
                "    if detail: message += '\\n' + str(detail)[-2000:]\n"
                "    message = " + repr("task=" + instance_id + "; scope=" + str(scope) + "; ") + " + message\n"
                "    record = {'summary': message, 'command': getattr(exc, 'recipe_command', None)}\n"
                "    print(" + repr(TASK_FAILURE_PREFIX) + " + json.dumps(record), flush=True)\n"
                "    raise RuntimeError(message) from None\nPY_GUEST\n")
    return wrapped


def guest_failure_diagnostics(image):
    """Read-only recovery of the guest's firstboot failure, including kernel OOM."""
    messages = []
    task_failure = None
    # APT's native diagnostic is in a separate file; its exception embeds
    # every .deb argument and can otherwise consume the broker error budget.
    for path in ("/opt/swe-gym-os/install.log", "/opt/swe-gym-build/os-artifacts/install.log"):
        try:
            result=subprocess.run(["virt-cat", "-a", str(image), path], capture_output=True,
                                  timeout=_versioned_host_subprocess_timeout(),check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            messages.append(path+": diagnostic unavailable: "+str(exc))
            continue
        if result.returncode==0:
            detail=result.stdout.decode(errors="replace").strip()
            if detail:
                messages.append(path+":\n"+detail[-1800:])
    for path in ("/etc/gpt-trace-image-build-failed", "/var/log/swe-gym-lite-builder.log"):
        try:
            result = subprocess.run(
                ["virt-cat", "-a", str(image), path], capture_output=True,
                timeout=120, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            messages.append(f"{path}: diagnostic unavailable: {exc}")
            continue
        if result.returncode == 0:
            output = result.stdout.decode(errors="replace")
            if path.endswith("/swe-gym-lite-builder.log"):
                for line in reversed(output.splitlines()):
                    if line.startswith(TASK_FAILURE_PREFIX):
                        try:
                            record = json.loads(line[len(TASK_FAILURE_PREFIX):])
                        except ValueError:
                            break
                        if isinstance(record, dict) and isinstance(record.get('summary'), str):
                            task_failure = record['summary']
                        break
            messages.append(f"{path}:\n" + output[-6000:])
    try:
        with tempfile.TemporaryDirectory(prefix="gpt-trace-guest-journal-") as directory:
            extracted = subprocess.run(
                ["virt-copy-out", "-a", str(image), "/var/log/journal", directory],
                capture_output=True, timeout=180, check=False)
            if extracted.returncode == 0:
                journal = subprocess.run(
                    ["journalctl", "--directory", str(Path(directory) / "journal"),
                     "--boot=0", "--no-pager", "-o", "short-iso", "-n", "2000"],
                    capture_output=True, timeout=60, check=False)
                if journal.returncode == 0:
                    lines = journal.stdout.decode(errors="replace").splitlines()
                    relevant = [line for line in lines if re.search(
                        r"oom|out of memory|killed process|failed with result|guestfs-firstboot", line, re.I)]
                    if relevant:
                        messages.append("guest system journal:\n" + "\n".join(relevant[-60:]))
    except (OSError, subprocess.TimeoutExpired) as exc:
        messages.append(f"guest journal unavailable: {exc}")
    if task_failure is not None:
        messages.insert(0, f"failed guest image: {image}\n{task_failure}")
    return "\n".join(messages)[:12000] or "no readable guest diagnostics"


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def common_archive_provenance(lock, filenames, npm_urls, verified, bootstrap_sha):
    return {
        "schema": 1,
        "kind": "verified-input-archives",
        "miniconda": {"sha256": bootstrap_sha, "size": verified[bootstrap_sha]},
        "conda": {sha: {"url": artifact["url"], "size": verified[sha]}
                  for sha, artifact in sorted(lock["artifacts"].items())},
        "pip": {name: {"sha256": sha, "size": verified[sha]}
                for name, sha in sorted(filenames.items())},
        "npm": [{**row, "size": verified[row["sha256"]]} for row in npm_urls],
    }


class PublishedPoolArchives:
    def __init__(self, root, inventory):
        from gpt_trace_transport.local_templates import safe
        self.root = safe(root, directory=True, immutable=True)
        self.objects = inventory["objects"]
        self.files = {row["path"]: row for row in inventory["files"]}
        if len(self.files) != len(inventory["files"]):
            raise RuntimeError("duplicate sealed pool inventory entries")
        self.sizes = {}
        self.paths = {}

    def file(self, relative, sha, size):
        from gpt_trace_transport.local_templates import safe
        row = self.files.get(relative)
        if (not isinstance(sha, str) or not SHA.fullmatch(sha) or type(size) is not int
                or size < 0 or row is None or row.get("sha256") != sha
                or row.get("size") != size or row.get("type") == "symlink"):
            raise RuntimeError("archive differs from verified publication: " + relative)
        path = self.root / relative
        if not path.is_relative_to(self.root) or ".." in Path(relative).parts:
            raise RuntimeError("invalid sealed archive path")
        for parent in path.parents:
            if parent == self.root:
                break
            safe(parent, directory=True, immutable=True)
        path = safe(path, immutable=True)
        if path.stat().st_size != size:
            raise RuntimeError("sealed archive size changed: " + relative)
        return path

    def archive(self, sha):
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise RuntimeError("invalid dependency pool archive identity")
        if sha not in self.paths:
            row = self.objects.get(sha)
            relative = "objects/sha256/" + sha[:2] + "/" + sha
            if (not isinstance(row, dict) or row.get("path") != relative
                    or row.get("sha256") != sha):
                raise RuntimeError("archive missing from verified publication: " + sha)
            self.paths[sha] = self.file(relative, sha, row.get("size"))
            self.sizes[sha] = row["size"]
        return self.paths[sha]

    def metadata(self, relative):
        row = self.files[relative]
        path = self.file(relative, row["sha256"], row["size"])
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise RuntimeError("published metadata changed: " + relative)
        return json.loads(raw)

def effective_pool_inputs(inventory, closure, pip_filenames):
    nonapt = {category: groups for category, groups in inventory['provenance'].items()
              if category != 'apt'}
    shas = {sha for groups in nonapt.values() for hashes in groups.values() for sha in hashes}
    # These files are read by the builder itself, not simply download receipts.
    files = {row['path']: row for row in inventory['files']
             if row['path'].startswith(('git/', 'git-extra/'))
             or (Path(row['path']).parent == Path('metadata') and
                 (Path(row['path']).match('pip-plan-*.json') or row['path'] in
                  ('metadata/vcs-frozen.json', 'metadata/conda-effective-lock.json')))}
    inputs = {'schema': 1, 'objects': {sha: inventory['objects'][sha] for sha in sorted(shas)},
              'provenance': nonapt, 'files': files,
              'url_index': {url: sha for url, sha in inventory['url_index'].items() if sha in shas},
              **{key: inventory[key] for key in ('task_plan', 'environment_plan', 'git_plan',
                                                 'conda_transactions', 'conda_lock_sha256')}}
    recipe_provenance = {key: value for key, value in nonapt.items()
                         if key not in ('python', 'python-source', 'python-exploration', 'conda-exploration')}
    recipe_shas = {sha for groups in recipe_provenance.values() for hashes in groups.values() for sha in hashes}
    # Pip planning steps are broker inputs, not bytes exposed to a recipe.
    # Its exact wheelhouse is independently bound by the recipe scope. Retain
    # the VCS requests that actually determine the staged task Git inputs.
    task_sources = {task: {field: row[field] for field in ('repo', 'base_commit', 'env_hash', 'vcs', 'optional_vcs')
                           if field in row} for task, row in inventory['task_plan'].items()}
    recipe_inputs = {**inputs, 'task_plan': task_sources, 'provenance': recipe_provenance,
                     'objects': {sha: inputs['objects'][sha] for sha in recipe_shas},
                     'files': {name: row for name, row in files.items() if not Path(name).match('pip-plan-*.json')},
                     'url_index': {url: sha for url, sha in inputs['url_index'].items() if sha in recipe_shas},
                     'pip': {name: inventory['objects'][sha] for name, sha in pip_filenames.items()}}
    apt = {'schema': 2,
           'resolved': sorted(closure['resolved'], key=lambda row: (row['package'], row['architecture'], row['version'], row['sha256'])),
           'golden_dpkg_status_sha256': closure['golden_dpkg_status_sha256'],
           'golden_package_inventory_sha256': closure['golden_package_inventory_sha256']}
    # APT filenames and identities are also consumed by the guest replay.
    apt['archives'] = {row['path']: row for row in inventory['files']
                       if Path(row['path']).parent in (Path('apt/archives'), Path('apt/isolated')) and Path(row['path']).suffix == '.deb'}
    def identity(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    nonapt_sha, recipe_sha, apt_sha = identity(inputs), identity(recipe_inputs), identity(apt)
    validation = {'apt_inputs_sha256': apt_sha, 'requested': sorted(closure['requested']),
                  'providers': closure.get('native_discovery', {}).get('providers', {})}
    return {'nonapt_inputs_sha256': nonapt_sha, 'apt_inputs_sha256': apt_sha,
            'recipe_inputs_sha256': recipe_sha,
            'apt_validation_sha256': identity(validation),
            'pool_inputs_sha256': identity({'nonapt': recipe_sha, 'apt': apt_sha})}


def os_replay_identity(manifest):
    return {key: manifest[key] for key in ('schema_version', 'artifacts', 'installed_before', 'installed_after')}


def os_validation_matches(manifest, closure, packages):
    return (manifest.get('schema_version') == 1
            and manifest.get('requested') == closure['requested']
            and manifest.get('artifacts') == {name: record for name, (_, record) in packages.items()}
            and manifest.get('native_headers', {}) == closure.get('native_discovery', {}).get('providers', {}))


def common_additive_candidate(previous, closure, packages):
    """Reject any update or replacement before selecting an old common volume.

    The new resolver later proves the exact installed inventory independently;
    this admission is based solely on signed archive identities.
    """
    old = previous['artifacts']
    current = {name: record for name, (_, record) in packages.items()}
    if not set(previous['requested']) <= set(closure['requested']):
        return False
    native = load_module('swegym_additive_archive_contract', GUEST.with_name('os_packages.py'))
    delta = native.additive_archive_delta(old, current)
    if not delta:
        return False
    installed = {(name.split(':')[0], row['architecture']) for name, row in previous['installed_after'].items()}
    return all((row['package'], row['architecture']) not in installed
               for row in delta.values() if 'private_libraries' not in row)


def select_native_common_stage(candidates, identity, closure, packages):
    from gpt_trace_transport.local_templates import safe, file_signature
    eligible = []
    for stage in candidates:
        receipt_path = stage / '.checkpoints/common-native-pending.json'
        if not receipt_path.is_file():
            continue
        prior = json.loads(safe(stage / 'build-identity.json', immutable=True).read_bytes())
        if prior.get('recipe_inputs_sha256') != identity['recipe_inputs_sha256']:
            continue
        if (stage / 'local-validation.json').exists():
            continue
        common = safe(stage / 'common.qcow2')
        previous = safe(stage / 'os/swe-gym-os/manifest.json', immutable=True)
        receipt = json.loads(safe(receipt_path, immutable=True).read_bytes())
        if receipt != {'schema': 1, 'pool_inputs_sha256': prior['pool_inputs_sha256'],
                        'image': list(file_signature(common)), 'os_manifest_sha256': digest(previous)}:
            # A stale receipt is never authority to mutate another image.
            continue
        if common.stat().st_nlink != 1:
            continue
        if ((stage / 'repos').exists() or any((stage / '.checkpoints').glob('task-*.json'))):
            raise RuntimeError('native common continuation has dependent task or repository state; preserved')
        manifest = json.loads(previous.read_bytes())
        if common_additive_candidate(manifest, closure, packages):
            eligible.append((stage, prior, manifest))
    return max(eligible, key=lambda row: _stage_score(row[0])) if eligible else None


def compatible_task_native_inputs(previous, current, env_hash, native):
    """Reuse a task across private additions restricted to other scopes."""
    if os_replay_identity(previous) == os_replay_identity(current):
        return True
    delta = native.additive_os_delta(previous, current)
    if delta is None or any('private_libraries' not in row for row in delta.values()):
        return False
    old = previous.get('native_headers', {})
    new = current.get('native_headers', {})
    if any(new.get(key) != row for key, row in old.items()):
        return False
    scope = native.native_scope('environment', env_hash)
    added = set(new) - set(old)
    return bool(added) and all(new[key].get('placement') == 'isolated'
                               and '#' in key and key.rsplit('#', 1)[1] != scope for key in added)


def validate_workspace_backing(image, backing, *, base, image_info):
    """Verify the recorded parent and the ancestry of any hardlinked alias."""
    from gpt_trace_transport.local_templates import safe
    image, base = safe(image), Path(base).absolute()
    info = image_info(image)
    name = info.get('backing-filename')
    if (info.get('format') != 'qcow2' or not isinstance(name, str) or not name
            or info.get('backing-filename-format') != 'qcow2'
            or info.get('format-specific', {}).get('data', {}).get('data-file')):
        raise RuntimeError('invalid workspace image format/backing: ' + str(image))
    actual = Path(os.path.abspath(image.parent / name))
    reported = info.get('full-backing-filename')
    if (reported is not None and Path(os.path.abspath(image.parent / reported)) != actual):
        raise RuntimeError('workspace backing names disagree: ' + str(image))
    expected = safe(backing, immutable=True)
    if (not actual.is_relative_to(base.parent) or not expected.is_relative_to(base.parent)
            or not actual.is_file() or not safe(actual, immutable=True).samefile(expected)):
        raise RuntimeError('workspace backing identity changed; retained: ' + str(image)
                           + '; actual=' + str(actual) + '; recorded=' + str(expected))
    if actual != expected and expected != base:
        actual_chain, expected_chain = (_common_chain(path, base, image_info)
                                        for path in (actual, expected))
        if (len(actual_chain) != len(expected_chain)
                or not all(a.samefile(b) for a, b in zip(actual_chain, expected_chain))):
            raise RuntimeError('workspace parent aliases have different ancestry; retained: ' + str(image))


def task_workspace_common_compatible(backing, common, historical_stages, identity, item,
                                     os_manifest, common_cache, environment_inventory, *,
                                     base, image_info, completion_matches, guest_json, native):
    """Admit an owned scratch on its original common using the existing donor contract.

    Never change its QCOW2 parent. A change of host path or allocation is not
    itself a change of recipe inputs. The completed common's guest proofs and
    exact environment/native inputs, not its inode alone, govern reuse.
    """
    from gpt_trace_transport.local_templates import safe
    backing = safe(backing, immutable=True)
    common = safe(common, immutable=True)
    if backing == common:
        return True
    old_chain = _common_chain(backing, base, image_info)
    current_chain = _common_chain(common, base, image_info)
    if (len(old_chain) == len(current_chain)
            and all(a.samefile(b) for a, b in zip(old_chain, current_chain))):
        return True
    stage = next((Path(path).absolute() for path in historical_stages
                  if Path(path).absolute() / 'common.qcow2' == backing), None)
    if stage is None:
        raise RuntimeError('workspace parent has no admitted historical common identity; retained: '
                           + str(backing) + '; current=' + str(common))
    prior = json.loads(safe(stage / 'build-identity.json', immutable=True).read_bytes())
    if (not _compatibility_matches(prior.get('compatibility'), identity['compatibility'])
            or any(not SHA.fullmatch(str(prior.get(key))) for key in
                   ('pool_inputs_sha256', 'apt_inputs_sha256'))):
        raise RuntimeError('workspace historical common identity is invalid; retained: ' + str(backing))
    marker = {'schema': 3, 'kind': 'common',
              'template_abi': prior['compatibility']['template_abi'],
              'source_fingerprint': prior['compatibility']['source_fingerprint'],
              'pool_inputs_sha256': prior['pool_inputs_sha256']}
    if (not completion_matches(backing, COMMON_COMPLETION, marker)
            or guest_json(backing, COMMON_INPUTS_COMPLETION) !=
                {**marker, 'kind': 'common-inputs', 'apt_inputs_sha256': prior['apt_inputs_sha256']}):
        raise RuntimeError('workspace historical common completion proof differs; retained: ' + str(backing))
    previous_os = json.loads(safe(stage / 'os/swe-gym-os/manifest.json', immutable=True).read_bytes())
    installed_os = guest_json(backing, '/opt/swe-gym-lite/os-manifest.json')
    if os_replay_identity(installed_os) != os_replay_identity(previous_os):
        raise RuntimeError('workspace historical installed OS proof differs; retained: ' + str(backing))
    if prior['pool_inputs_sha256'] != identity['pool_inputs_sha256']:
        if (prior.get('recipe_inputs_sha256') != identity['recipe_inputs_sha256']
                or not compatible_task_native_inputs(installed_os, os_manifest, item['env_hash'], native)):
            return False
    elif os_replay_identity(previous_os) != os_replay_identity(os_manifest):
        raise RuntimeError('identical workspace inputs have different installed OS inventories; retained: '
                           + str(backing))
    if (guest_json(backing, '/opt/swe-gym-lite/environment-cache-provenance.json') != common_cache
            or guest_json(backing, '/opt/swe-gym-lite/environments/' + item['env_hash'] + '.json')
                != environment_inventory):
        raise RuntimeError('compatible workspace environment/archive proof differs; retained: ' + str(backing))
    return True


def published_apt_archives(archives, closure):
    identities = {row["sha256"]: row for row in closure["resolved"]}
    if len(identities) != len(closure["resolved"]):
        raise RuntimeError("duplicate signed APT archive identities")
    result = {}
    for relative, row in archives.files.items():
        path = Path(relative)
        if path.parent not in (Path("apt/archives"), Path("apt/isolated")) or path.suffix != ".deb":
            continue
        sha = row["sha256"]
        if sha not in identities:
            raise RuntimeError("unregistered APT archive in verified publication")
        entry = identities[sha]
        record = {key: entry[key] for key in ("package", "version", "architecture")}
        if ('private_libraries' in entry) != (path.parent == Path('apt/isolated')):
            raise RuntimeError('signed APT archive placement differs')
        if 'private_libraries' in entry:
            record['private_libraries'] = entry['private_libraries']
        if path.name in result:
            raise RuntimeError('duplicate signed APT archive filename')
        record.update(sha256=sha, size=row["size"])
        result[path.name] = (archives.file(relative, sha, row["size"]), record)
    if {record["sha256"] for _, record in result.values()} != set(identities):
        raise RuntimeError("signed APT archive closure incomplete")
    return result


def bind_os_archives(folder, manifest, closure, packages):
    from gpt_trace_transport.local_templates import safe
    safe(folder, directory=True)
    if not os_validation_matches(manifest, closure, packages):
        raise RuntimeError("completed OS manifest differs from signed APT closure")
    if set(path.name for path in folder.glob("*.deb")) - packages.keys():
        raise RuntimeError("unexpected OS archive in resolved closure")
    for name, (source, _) in packages.items():
        path = folder / name
        if path.exists() or path.is_symlink():
            safe(path)
            if path.samefile(source):
                continue
        # Install the already authenticated inode, never trust a prior guest
        # copy based only on its filename, size or claimed digest.
        temporary = folder / (".apt-link-" + uuid.uuid4().hex)
        try:
            os.link(source, temporary)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    from gpt_trace_transport.local_templates import sync_directory
    sync_directory(folder)


def common_input_mode(image, expected, *, list_directory, read_json, legacy_ready):
    if not image.exists():
        return "bootstrap"
    entries = list_directory(image, "/opt")
    if "swe-gym-lite" not in entries:
        return "bootstrap"
    runtime = list_directory(image, "/opt/swe-gym-lite")
    if Path(COMMON_INPUTS_COMPLETION).name in runtime:
        if read_json(image, COMMON_INPUTS_COMPLETION) != expected:
            raise RuntimeError("common input checkpoint differs from verified pool")
        return "prepared"
    if Path(COMMON_BOOTSTRAP_COMPLETION).name in runtime:
        if read_json(image, COMMON_BOOTSTRAP_COMPLETION) != {**expected, "kind": "common-bootstrap"}:
            raise RuntimeError("common bootstrap checkpoint differs from verified pool")
        return "bootstrap-prepared"
    if "miniconda3" in entries and legacy_ready():
        return "resume-inputs" if "swe-gym-build" in entries else "legacy-prepared"
    return "bootstrap"


def copy_git_mirror(source, destination):
    """Keep all pinned Git objects, including commits not reachable from refs.

    Git clone would omit such objects. Copy mutable ref/configuration files but
    hardlink immutable object data on the same filesystem. Refs can then be
    updated privately without changing the verified dependency pool.
    """
    source, destination = Path(source), Path(destination)
    if source.is_symlink() or not source.is_dir() or destination.exists():
        raise RuntimeError('unsafe Git mirror clone request')

    def copy_object_or_metadata(src, dst):
        src = Path(src)
        if src.is_symlink() or not src.is_file():
            raise RuntimeError('unsafe Git mirror file: ' + str(src))
        parts = src.relative_to(source).parts
        if (len(parts) == 3 and parts[0] == 'objects'
                and ((parts[1] == 'pack' and src.suffix in ('.pack', '.idx', '.rev', '.bitmap'))
                     or (re.fullmatch(r'[0-9a-f]{2}', parts[1])
                         and re.fullmatch(r'[0-9a-f]{38}|[0-9a-f]{62}', parts[2])))):
            os.link(src, dst)
        else:
            shutil.copy2(src, dst)

    shutil.copytree(source, destination, symlinks=False,
                    copy_function=copy_object_or_metadata)


def local_submodule_mirror(url, commit, dependency_pool, cache_root, *, repository_from_url, command):
    """Resolve only exact Git objects already acquired in the sealed pool."""
    try:
        normalized = repository_from_url(url)
    except ValueError as exc:
        raise RuntimeError("invalid pinned Git submodule URL: " + str(exc)) from exc
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise RuntimeError("untrusted Git submodule commit: " + normalized)
    origin = dependency_pool / "git-extra" / (normalized.replace("/", "_") + ".git")
    if not origin.is_dir() or origin.is_symlink():
        raise RuntimeError("submodule was not acquired: " + normalized)
    command("git", "--git-dir", str(origin), "cat-file", "-e", commit + "^{commit}")
    key = "submodule-" + hashlib.sha256(url.encode()).hexdigest() + ".git"
    destination = cache_root / key
    if destination.is_symlink() or (destination.exists() and not destination.is_dir()):
        raise RuntimeError("untrusted submodule cache path: " + normalized)
    if not destination.exists():
        copy_git_mirror(origin, destination)
    command("git", "--git-dir", str(destination), "cat-file", "-e", commit + "^{commit}")
    return destination


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    with temporary.open("w") as output:
        os.fchmod(output.fileno(), 0o444)
        json.dump(value, output, sort_keys=True, separators=(",", ":"))
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def offline_service_mask_arguments(unit, guest_root=Path("/")):
    """Disable an installed service and replace its offline unit with a mask."""
    guest_root = Path(guest_root)
    unit_path = guest_root / "etc/systemd/system" / unit
    disable = shlex.join(["systemctl", "--root=" + str(guest_root), "disable", unit])
    mask = shlex.join(["ln", "-sfnT", "/dev/null", str(unit_path)])
    return ["--run-command", disable + " && " + mask]


def template_golden_isolation_arguments(guest_root=Path("/")):
    """Mask the inherited golden constructor before starting a template guest."""
    return offline_service_mask_arguments("gpt-trace-golden-build.service", guest_root)


def template_bundle_upload_arguments(directory, installed_contract, current_contract, source_root=ROOT):
    """Refresh build-only controls and native supervisors in mutable overlays."""
    if not isinstance(installed_contract, dict):
        raise RuntimeError("invalid installed golden guest contract")
    cadence = current_contract["progress_interval_seconds"]
    cleanup = current_contract["cleanup_timeout_seconds"]
    limit = _versioned_host_subprocess_timeout()
    if not (type(cleanup) is type(cadence) is int and 1 <= cadence <= limit <= 180
            and 1 <= cleanup <= limit):
        raise RuntimeError("invalid template guest operation controls")
    contract = {**installed_contract, "progress_interval_seconds": cadence,
                "cleanup_timeout_seconds": cleanup}
    destination = Path(directory) / "guest-contract.json"
    atomic_json(destination, contract)
    source = Path(source_root) / "infra/workstation/image"
    files = ((destination, destination.name),
             (source / "apt_downloads.py", "apt_downloads.py"),
             (source / "template_conda_trace.py", "conda_trace.py"))
    arguments = []
    for path, guest_name in files:
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("missing versioned template guest bundle input: " + str(path))
        arguments.extend(("--upload", str(path) + ":/opt/gpt-trace/bundle/" + guest_name))
    return arguments


def free_space(path, margin):
    free = shutil.disk_usage(path).free
    if free < margin:
        raise RuntimeError(f"host free-space safety margin reached: {free} < {margin} bytes")


def _payload_batches(payload):
    byte_limit = _CONTROLS["template_payload_batch_mib"] * 1024**2
    member_limit = _CONTROLS["template_payload_batch_members"]
    if payload.is_symlink() or not payload.is_dir():
        raise ValueError("invalid template payload directory")
    entries, size = [], 0
    for path in (payload, *sorted(payload.rglob("*"))):
        info = path.lstat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise ValueError("unsupported file in template payload: " + str(path))
        weight = info.st_size if stat.S_ISREG(info.st_mode) else 0
        if entries and (len(entries) >= member_limit or size + weight > byte_limit):
            yield entries
            entries, size = [], 0
        entries.append(path.relative_to(payload.parent))
        size += weight
    if entries:
        yield entries


def _inject_payload(image, payload, work, run, *, completed_batches=0, checkpoint=None):
    batches = list(_payload_batches(payload))
    if type(completed_batches) is not int or not 0 <= completed_batches <= len(batches):
        raise RuntimeError("invalid payload injection checkpoint")
    with tempfile.TemporaryDirectory(prefix=".guest-payload-", dir=work) as temporary:
        staging = Path(temporary)
        names, archive = staging / "names", staging / "payload.tar"
        for index, batch in enumerate(batches, start=1):
            if index <= completed_batches:
                continue
            names.write_bytes(b"".join(os.fsencode(path) + b"\0" for path in batch))
            run("tar", "-C", str(payload.parent), "--no-recursion", "--null",
                "--verbatim-files-from", "--files-from=" + str(names), "-cf", str(archive))
            run("virt-tar-in", "-a", str(image), str(archive), "/opt")
            if checkpoint is not None:
                with Path(image).open("rb") as disk:
                    os.fsync(disk.fileno())
                checkpoint(index, len(batches))



def command(*args, cwd=None, timeout=None, log=None, margin=0, monitor=None, tail_file=None, watch=None, **kwargs):
    if watch is not None and (tail_file is None or timeout is not None):
        raise ValueError("guest supervision requires a serial log and its own deadlines")
    if timeout is None:
        timeout = _versioned_host_subprocess_timeout()
    print("+", " ".join(str(arg) for arg in args), flush=True)
    if monitor:
        free_space(monitor, margin)
    # A log file prevents unbounded QEMU/build output from filling host RAM.
    output = Path(log).open("a+b") if log else tempfile_output()
    try:
        deadline = time.monotonic() + timeout
        process = subprocess.Popen(args, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True, **kwargs)
        serial_cursor = 0
        serial_pending = b""

        def stream_serial_phases():
            nonlocal serial_cursor, serial_pending
            if tail_file is None or not Path(tail_file).is_file():
                return
            with Path(tail_file).open("rb") as serial:
                serial.seek(serial_cursor)
                if chunk := serial.read(65536):
                    serial_cursor += len(chunk)
                    if watch is not None:
                        watch.feed(chunk)
                    serial_pending += chunk
                    while b"\n" in serial_pending:
                        line, serial_pending = serial_pending.split(b"\n", 1)
                        if b"GPTTRACE_PHASE " in line:
                            print("[guest] " + line.decode("utf-8", errors="replace")[-2000:], flush=True)
                    if len(serial_pending) > 65536:
                        serial_pending = serial_pending[-65536:]
                    return True
            return False

        try:
            while True:
                remaining = watch.check() if watch is not None else deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("host build command timed out")
                status = process.poll()
                pending_serial = stream_serial_phases()
                if status is not None and not pending_serial:
                    break
                if monitor:
                    free_space(monitor, margin)
                if not pending_serial:
                    time.sleep(min(1, remaining))
            if status == 0 and watch is not None:
                watch.require_complete()
        except BaseException:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=_versioned_host_subprocess_timeout())
            raise
        if process.returncode:
            output.seek(0, os.SEEK_END)
            output.seek(max(0, output.tell()-4000))
            raise RuntimeError(f"host build command failed ({process.returncode}): {output.read().decode(errors='replace')}")
    finally:
        output.close()


def tempfile_output():
    import tempfile
    return tempfile.TemporaryFile()


def capture(*args):
    return subprocess.check_output(args, timeout=_versioned_host_subprocess_timeout())


def verify_sources(inputs, mirrors):
    task_count = len(inputs["tasks"]); env_count = len(inputs["environments"])
    if task_count == 0 or env_count == 0:
        raise RuntimeError("Lite task/environment invariants changed")
    repos = {item["repo"] for item in inputs["tasks"].values()}
    if not repos:
        raise RuntimeError("Lite repository invariant changed")
    missing = []
    for item in inputs["tasks"].values():
        mirror = mirrors / (item["repo"].replace("/", "_") + ".git")
        status = subprocess.run(["git", "--git-dir", str(mirror), "cat-file", "-e", item["base_commit"] + "^{commit}"], capture_output=True, timeout=_versioned_host_subprocess_timeout())
        if status.returncode:
            missing.append(item["instance_id"])
    if missing:
        raise RuntimeError("missing exact Lite base commits: " + ", ".join(missing))
    # Verify the implementation-time environment snapshots against actual Git
    # objects, including upstream's ordered path-search 404s.
    for url, snapshot in inputs["snapshots"].items():
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "raw.githubusercontent.com":
            raise RuntimeError("untrusted environment source URL")
        owner, name, commit, filename = parsed.path.lstrip("/").split("/", 3)
        mirror = mirrors / (owner + "_" + name + ".git")
        result = subprocess.run(["git", "--git-dir", str(mirror), "show", commit + ":" + filename], capture_output=True, timeout=_versioned_host_subprocess_timeout())
        if snapshot["status_code"] == 404:
            if result.returncode == 0:
                raise RuntimeError("pinned upstream path selection changed")
        elif result.returncode or result.stdout.decode("utf-8") != snapshot["text"]:
            raise RuntimeError("environment content at exact base_commit changed")
    print(f"source validation: tasks={task_count} repos={len(repos)} env_hashes={env_count} unmapped=0 missing_base_commits=0", flush=True)


MEMORY_PROBE_PORT = "org.gpttrace.memory.0"
MEMORY_PROBE_CHARDEV = "gpttrace-memory"


def memory_probe_command():
    controls = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']
    return ['/usr/bin/python3', '-I', '-B', '-c',
            (ROOT / 'scripts/guest_memory_probe.py').read_text(), MEMORY_PROBE_PORT,
            str(controls['progress_interval_seconds']), str(controls['timeout_seconds'])]


def memory_probe_arguments(path, *, controller):
    result = ['-device', 'virtio-serial-pci'] if controller else []
    result += ['-chardev', 'socket,id=' + MEMORY_PROBE_CHARDEV + ',path=' + str(path).replace(',', ',,') + ',server=on,wait=off',
               '-device', 'virtserialport,chardev=' + MEMORY_PROBE_CHARDEV + ',name=' + MEMORY_PROBE_PORT]
    return result


def firstboot(body, *, shared_warm_cache=False, memory_probe=False):
    # Completed work images remain allocated; discard only unused filesystem
    # blocks before committing the completion marker.
    cache_setup = r'''
test -b /dev/vdb
cache_type=$(blkid -o value -s TYPE /dev/vdb 2>/dev/null || true)
if test -z "$cache_type"; then
    template_step cache-format mkfs.ext4 -F -L GPTTRACE_WARM_CACHE /dev/vdb
elif test "$cache_type" != ext4; then
    echo "unexpected shared warm-cache filesystem: $cache_type" >&2
    exit 1
fi
mkdir -p /mnt/gpt-trace-warm-cache
template_step cache-mount mount -o noatime,nosuid,nodev /dev/vdb /mnt/gpt-trace-warm-cache
WARM_CACHE_MOUNT=/mnt/gpt-trace-warm-cache
marker="$WARM_CACHE_MOUNT/.gpt-trace-warm-cache-v1"
if test ! -e "$marker"; then
    extra=$(find "$WARM_CACHE_MOUNT" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit)
    test -z "$extra"
    printf 'gpt-trace-swe-gym-warm-cache-v1\n' > "$marker"
    chmod 600 "$marker"
fi
test "$(cat "$marker")" = gpt-trace-swe-gym-warm-cache-v1
export GPT_TRACE_SHARED_WARM_CACHE="$WARM_CACHE_MOUNT"
''' if shared_warm_cache else ""
    script = """#!/bin/bash
set -eo pipefail
exec > /var/log/swe-gym-lite-builder.log 2>&1
export GPTTRACE_TEMPLATE_TRACE=1
export GPTTRACE_TEMPLATE_TIMEOUT=__TEMPLATE_SECONDS__
template_event() {
    printf 'GPTTRACE_TEMPLATE %s %s\\n' "$1" "$2" > /dev/ttyS0
}
template_step() {
    local phase=$1 rc=0
    shift
    template_event begin "$phase"
    "$@" || rc=$?
    template_event end "$phase"
    return "$rc"
}
template_copy_files() {
    local src=$1 dest=$2 item
    find "$src" -mindepth 1 -maxdepth 1 -print0 |
    while IFS= read -r -d '' item; do
        template_step copy-build-input cp -a "$item" "$dest/" || return "$?"
    done
}
WARM_CACHE_MOUNT=
finish() {
    rc=$?
    trap - EXIT
    if [ "$rc" -eq 0 ] && ! template_step filesystem-trim fstrim -av; then
        echo 'failed to trim template filesystem'
        rc=1
    fi
    if test -n "$WARM_CACHE_MOUNT" && mountpoint -q "$WARM_CACHE_MOUNT"; then
        if ! template_step warm-cache-sync sync -f "$WARM_CACHE_MOUNT"; then
            rc=1
        fi
        if ! template_step warm-cache-unmount umount "$WARM_CACHE_MOUNT"; then
            echo 'failed to unmount shared warm cache'
            rc=1
        fi
    fi
    if [ "$rc" -eq 0 ] &&
        echo ok > /etc/gpt-trace-image-build-complete &&
        template_step completion-proof sync; then
        template_event shutdown complete
    else
        rm -f /etc/gpt-trace-image-build-complete
        if [ "$rc" -eq 0 ]; then rc=1; fi
        echo "$rc" > /etc/gpt-trace-image-build-failed
        template_step failure-sync sync || true
        template_event shutdown failed
    fi
    systemctl poweroff --no-block
}
trap finish EXIT
template_step reset-completion rm -f /etc/gpt-trace-image-build-complete /etc/gpt-trace-image-build-failed
template_step stop-desktop systemctl stop --no-block gpt-trace-workstation-agent.service display-manager.service 2>/dev/null || true
if [ "$(wc -l </proc/swaps)" -gt 1 ]; then
    template_step swap-disable swapoff -a
fi
legacy_swap=/root/.gpt-trace-swe-gym-build.swap
test ! -L "$legacy_swap"
if test -e "$legacy_swap"; then
    test -f "$legacy_swap"
    test "$(stat -c %u:%a "$legacy_swap")" = "0:600"
    template_step remove-legacy-swap rm -- "$legacy_swap"
fi
""" + cache_setup + body + "\n"
    if memory_probe:
        script = script.replace('trap finish EXIT\n', 'trap finish EXIT\n' +
                                shlex.join(memory_probe_command()) + ' &\n', 1)
    return script.replace("__TEMPLATE_SECONDS__", str(_versioned_host_subprocess_timeout()))

def root_growth():
    # cloud-guest-utils comes from the verified, locally staged .deb closure.
    return r'''
root_device=$(findmnt -n -o SOURCE /)
test "$(findmnt -n -o FSTYPE /)" = ext4
parent=$(lsblk -n -o PKNAME "$root_device")
partition=$(lsblk -n -o PARTN "$root_device")
test -n "$parent" && test -n "$partition"
if growth_output=$(template_step partition-grow growpart "/dev/$parent" "$partition" 2>&1); then
    printf '%s\n' "$growth_output"
else
    growth_rc=$?
    printf '%s\n' "$growth_output"
    # growpart returns 1 for an already full-size partition (NOCHANGE).
    # Any other error, including exit 1 without NOCHANGE, must still fail.
    if [ "$growth_rc" -ne 1 ] || [[ "$growth_output" != NOCHANGE:* ]]; then
        echo "growpart failed with exit status $growth_rc" >&2
        exit "$growth_rc"
    fi
fi
template_step filesystem-grow resize2fs "$root_device"
'''


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def generation_identity(resolved):
    """Called only after package resolution, setup-cache preparation and disk validation."""
    return hashlib.sha256(json.dumps(resolved, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def task_scratch_attempts(path):
    """Enumerate only the recorded task scope's supported workspace names."""
    path = Path(path)
    attempts = [(0, path), (float("inf"), path.with_name(path.stem + ".active" + path.suffix))]
    for candidate in path.parent.glob(path.stem + '.retry-*' + path.suffix):
        number = candidate.stem.removeprefix(path.stem + '.retry-')
        if not number.isascii() or not number.isdecimal() or int(number) < 1 or str(int(number)) != number:
            raise RuntimeError('invalid preserved task scratch attempt: ' + str(candidate))
        attempts.append((int(number), candidate))
    return [candidate for _, candidate in sorted(attempts, reverse=True)]


def select_task_scratch(path, *, matches, completed):
    """Find completed work before considering any incomplete attempt."""
    from gpt_trace_transport.local_templates import safe
    incomplete = None
    for candidate in task_scratch_attempts(path):
        if candidate.is_symlink() or (candidate.exists() and not candidate.is_file()):
            raise RuntimeError('unsafe preserved task scratch attempt: ' + str(candidate))
        if not candidate.exists():
            continue
        safe(candidate)
        if not matches(candidate):
            continue
        if completed(candidate):
            return candidate, True
        if incomplete is None:
            incomplete = candidate
    return incomplete, False


def make_immutable(folder):
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise RuntimeError("symlink in immutable host generation")
        path.chmod(0o555 if path.is_dir() else 0o444)
        if path.is_file():
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
    for path in [*sorted((p for p in folder.rglob("*") if p.is_dir()), reverse=True), folder]:
        path.chmod(0o555)
        fd = os.open(path, os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def install_generation(staged, target_root, manifest, validate, *, record=True):
    """Rename only sealed bytes; validate before a separate atomic activation."""
    generation = manifest["generation"]
    generations = target_root / "generations"
    generations.mkdir(mode=0o755, exist_ok=True)
    final = generations / generation
    if final.exists():
        raise RuntimeError("generation already exists; refusing any content replacement")
    existing_manifest = staged / "manifest.json"
    if existing_manifest.exists():
        if json.loads(existing_manifest.read_bytes()) != manifest:
            raise RuntimeError("sealed manifest differs; preserved")
    else: atomic_json(existing_manifest, manifest)
    make_immutable(staged)
    # Moving a directory between parents requires updating its '..' entry on
    # hosts without DAC override. Contents are already immutable; seal the top
    # directory again immediately after rename, before validation/activation.
    operation_id = os.environ.get("GPT_TRACE_PREPARATION_ID")
    if record and operation_id is not None:
        from workstation_broker.preparation import record_built_generation
        record_built_generation(operation_id, generation)
    staged.chmod(0o755)
    os.rename(staged, final)
    final.chmod(0o555)
    fd = os.open(final, os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    fd = os.open(generations, os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    try:
        validate(final, generation)
    except BaseException:
        final.chmod(0o755)
        os.rename(final, staged)
        staged.chmod(0o555)
        for directory in (staged, generations, target_root):
            fd = os.open(directory, os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        if record and operation_id is not None:
            from workstation_broker.preparation import record_rejected_generation
            record_rejected_generation(operation_id, generation)
        raise
    return final


def compose_generation(template_root, base, source_root, witness, recipes, publication, inventory):
    """Seal the selected recipe bytes alongside the already-proved disk chain."""
    from gpt_trace_transport.local_templates import (compatibility, relative, safe, seal_validation,
                                                     sync_directory, verify_local_validation, verify_manifest,
                                                     wheel_files as checked_wheel_files)
    if not SHA.fullmatch(witness):
        raise RuntimeError("invalid exploration generation identity")
    target_root = template_root / "swe-gym-lite"
    origin = safe(target_root / "generations" / witness, directory=True, immutable=True)
    expected = compatibility(base, source_root)
    manifest = verify_manifest(origin, expected, source_root=source_root)
    verified = verify_local_validation(origin, manifest, expected=expected, complete=False)["files"]
    resolved = json.loads(safe(origin / "resolved-inputs.json", immutable=True).read_bytes())
    receipt_path = safe(origin / "audit/recipe-proofs.json", immutable=True)
    if digest(receipt_path) != resolved["recipe_proofs_sha256"]:
        raise RuntimeError("scoped recipe receipts differ from the exploration generation")
    receipts = json.loads(receipt_path.read_bytes())
    mapping = manifest["task_artifacts"]
    if recipes.keys() != mapping.keys() or receipts.keys() != mapping.keys():
        raise RuntimeError("selected recipe coverage differs from verified templates")

    artifacts = dict(manifest["artifacts"])
    links = {row["path"]: row["path"] for record in manifest["templates"].values() for row in record["chain"][:-1]}
    links.update({name: name for name in verified if name.startswith('os/swe-gym-os/')})
    links.update({name: name for name in ('audit/environment-inventories.json', 'audit/environment-downloads.json')})
    audit = {name: {} for name in ('prepared-setups', 'task-inventories', 'vcs-provenance')}
    wheels, chosen_receipts, cache_provenance = {}, {}, {}
    wheel_reference_bytes = 0
    for logical, scope in sorted(recipes.items()):
        receipt = receipts[logical][scope]
        source = artifacts[mapping[logical]['task_source']]
        cache_key = mapping[logical]['setup_cache']
        cache = receipt['cache_record']
        if (cache['source_identity'] != source['source_identity'] or cache['logical_task_id'] != logical
                or cache['allowed_template_id'] != mapping[logical]['template_id']):
            raise RuntimeError('scoped setup cache belongs to another task')
        artifacts[cache_key] = cache
        links.update({row['path']: row['path'] for row in (source, cache)})
        audit['prepared-setups'][logical] = receipt['prepared']
        audit['task-inventories'][logical] = receipt['inventories']
        audit['vcs-provenance'][logical] = receipt['vcs']
        download_name = cache_key + '.downloads.json'
        links['audit/' + download_name] = receipt['downloads']
        cache_provenance[download_name] = verified[receipt['downloads']]['sha256']
        chosen_receipts[logical] = {scope: {**receipt, 'downloads': 'audit/' + download_name}}
        for wheel in checked_wheel_files(cache['wheel_files']).values():
            sha = wheel['sha256']
            row = manifest['wheel_cas'][sha]
            if row['size'] != wheel['size']:
                raise RuntimeError('scoped wheel differs from the verified wheel CAS')
            wheels[sha] = row
            links[row['path']] = row['path']
            wheel_reference_bytes += row['size']
    audit['recipe-proofs'] = chosen_receipts
    with tempfile.TemporaryDirectory(prefix='.compose-', dir=target_root) as temporary:
        staged = Path(temporary) / 'generation'
        staged.mkdir()
        for name, old in links.items():
            record = verified[old]
            source = safe(origin / relative(old), immutable=True)
            if source.stat().st_size != record['size']:
                raise RuntimeError('verified generation component size differs: ' + old)
            target = staged / relative(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, target)
        for name, value in audit.items():
            atomic_json(staged / 'audit' / (name + '.json'), value)

        resolved.update({name.replace('-', '_') + '_sha256': digest(staged / 'audit' / (name + '.json'))
                         for name in audit})
        pool = {'inventory_sha256': publication['manifest_sha256'], 'operation_id': inventory['operation_id'],
                'objects': len(inventory['objects'])}
        resolved.update(dependency_pool=pool, artifacts=artifacts, wheel_cas=wheels,
                        cache_provenance=cache_provenance, selected_recipe_scopes=recipes)
        generation = generation_identity(resolved)
        atomic_json(staged / 'resolved-inputs.json', resolved)
        selected_caches = [staged / row['path'] for row in artifacts.values() if row['kind'] == 'setup_cache']
        allocation = {**manifest['allocation'],
                      'setup_caches_physical_bytes': physical_bytes(selected_caches),
                      'setup_caches_logical_bytes': sum(path.stat().st_size for path in selected_caches),
                      'wheel_cas_physical_bytes': physical_bytes(staged / row['path'] for row in wheels.values()),
                      'wheel_cas_unique_logical_bytes': sum(row['size'] for row in wheels.values()),
                      'wheel_references_logical_bytes': wheel_reference_bytes}
        manifest = {**manifest, 'generation': generation, 'artifacts': artifacts, 'wheel_cas': wheels,
                    'dependency_pool': pool, 'allocation': allocation,
                    'resolved_inputs_sha256': digest(staged / 'resolved-inputs.json')}

        def verify(folder, identity):
            installed = verify_manifest(folder, expected, source_root=source_root)
            if installed != manifest or identity != generation:
                raise RuntimeError('composed generation differs from its sealed recipe selection')
            verify_local_validation(folder, installed, expected=expected)

        final = target_root / 'generations' / generation
        if final.exists() or final.is_symlink():
            safe(final, directory=True)
            if final.stat().st_mode & 0o222:
                final.chmod(0o555)
                sync_directory(final)
                sync_directory(final.parent)
            verify(final, generation)
        else:
            atomic_json(staged / 'manifest.json', manifest)
            seal_validation(staged, expected)
            install_generation(staged, target_root, manifest, verify, record=False)
    return generation


def build(args, *, progress, observe_native, recipe_options, recipe_archives):
    def report(stage, completed=None, total=None, unit="", details=""):
        if progress is not None:
            progress(stage, completed, total, unit, details)
    if os.geteuid() != 0:
        raise RuntimeError("local preparation requires the execution host root execution broker")
    from workstation_broker.preparation import (verify_worker_claim, _candidate_inventory,
                                                NativeResolutionRequired)
    job = verify_worker_claim(args.operation_id)
    pool_compatibility = job["compatibility"]
    candidate = job.get("exploration_build")
    if (not isinstance(candidate, dict) or job.get("exploration_proof") is not None
            or job.get("acquisition_plan") is not None):
        raise RuntimeError("template construction requires an active exploration assignment")
    dependency_pool, pool_record = _candidate_inventory(BASE.parent / "dependency-pool", job, candidate)
    publication = candidate["proof"]
    archives = PublishedPoolArchives(dependency_pool, pool_record)
    closure_relative = "metadata/apt-closure.json"
    rows = archives.metadata(closure_relative)
    payload_identity = effective_pool_inputs(pool_record, rows, {})
    apt_packages = published_apt_archives(archives, rows)
    if (args.virtual_gib, args.free_space_gib) != (VIRTUAL_GIB, FREE_SPACE_GIB):
        raise RuntimeError("local preparation capacity/deadline differs from the versioned recipe")
    for executable in ("git", "qemu-img", "virt-customize", "virt-cat", "virt-copy-out", "virt-tar-in", qemu_system_binary(), "dpkg-deb"):
        if shutil.which(executable) is None:
            raise RuntimeError("missing host build executable: " + executable)
    golden = load_module("swe_gym_kali_builder", ROOT / "infra/workstation/image/build.py")
    golden.require_host_build_runtime()
    from gpt_trace_transport.local_templates import compatibility
    installed = compatibility(BASE, ROOT)
    # The fetch operation is identified by the dependency-pool contract. The
    # template generation has a separate immutable golden/source identity.
    # Both are recorded in the final manifest; neither may be confused with
    # the other during resume.
    from gpt_trace_transport.local_templates import pool_contract
    if (not isinstance(pool_compatibility, dict) or
            pool_compatibility.get("pool_schema") != pool_contract(ROOT)["pool_schema"]):
        raise RuntimeError("preparation job lacks the verified dependency-pool contract")
    job = {**job, "compatibility": installed, "pool_compatibility": pool_compatibility}
    repository_from_url = load_module("swe_gym_pool_repository", ROOT / "scripts/superbench_pool.py").github_repository
    tools = load_module("swe_gym_task_sources", GUEST.with_name("task_sources.py"))
    target_root = TEMPLATES / "swe-gym-lite"
    target_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    from gpt_trace_transport.local_templates import safe
    for path in (TEMPLATES, target_root): safe(path, directory=True)
    cache_root = target_root / "build-cache"
    cache_root.mkdir(mode=0o700, exist_ok=True)
    if cache_root.is_symlink() or cache_root.stat().st_uid != 0 or cache_root.stat().st_mode & 0o077:
        raise RuntimeError("untrusted full-mirror host cache")
    with (target_root / "build.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # One deterministic resumable stage per *template identity*, not per
        # checkout/build implementation.  The operation ID is the hash of the
        # stable compatibility record, so code-only changes reuse this path.
        identity = {"schema": 5, "compatibility": job["compatibility"],
                    "pool_manifest_sha256": publication["manifest_sha256"], **payload_identity}
        staged = target_root / (".build-resumable-v5-" + args.operation_id + "-" + identity["pool_inputs_sha256"])
        # Keep absolute scratch backing paths valid: select a compatible stage
        # in place rather than renaming it to the new publication's name.
        migration = None
        if not staged.exists() and not staged.is_symlink():
            candidates = []
            for candidate in _compatible_stage_candidates(target_root, staged, identity):
                prior = json.loads(safe(candidate / "build-identity.json", immutable=True).read_bytes())
                if (prior.get("pool_inputs_sha256") == identity["pool_inputs_sha256"]
                        and not (candidate / "local-validation.json").exists()):
                    candidates.append(candidate)
            if candidates:
                staged = max(candidates, key=_stage_score)
            else:
                migration = select_native_common_stage(
                    _compatible_stage_candidates(target_root, staged, identity), identity, rows, apt_packages)
                if migration is not None:
                    staged, prior, previous_os = migration
                    journal = {'schema': 1, 'from': prior['pool_inputs_sha256'],
                               'to': identity['pool_inputs_sha256'], 'previous_apt_inputs_sha256': prior['apt_inputs_sha256'],
                               'previous_os': previous_os}
                    atomic_json(staged / '.checkpoints/common-native-migration.json', journal)
                    atomic_json(staged / 'build-identity.json', identity)
                    print('continuing uncommitted common across additive native APT round', flush=True)
        if staged.exists() and (staged / "local-validation.json").exists():
            prior = json.loads(safe(staged / "build-identity.json", immutable=True).read_bytes())
            if prior.get("pool_manifest_sha256") != publication["manifest_sha256"]:
                # A sealed generation is permanently bound to its publication.
                # Do not rewrite its manifest to impersonate another pool.
                staged = target_root / (staged.name + "-" + publication["manifest_sha256"])
        if staged.exists():
            from gpt_trace_transport.local_templates import safe
            safe(staged, directory=True)
            previous = staged / "build-identity.json"
            prior_identity = json.loads(safe(previous, immutable=True).read_text())
            if not _compatibility_matches(prior_identity.get("compatibility"), identity["compatibility"]):
                raise RuntimeError("persistent template stage belongs to another template contract; "
                                   "preserved; only make throw_volumes may remove it")
            if prior_identity.get("pool_inputs_sha256") != identity["pool_inputs_sha256"]:
                raise RuntimeError("existing template stage belongs to different verified build inputs; preserved")
            sealed_stage = (staged / "local-validation.json").exists()
            if prior_identity != identity and not sealed_stage:
                atomic_json(previous, identity)
            if sealed_stage:
                if prior_identity.get("pool_manifest_sha256") != publication["manifest_sha256"]:
                    raise RuntimeError("sealed template stage belongs to another publication")
                # An interrupted seal/atomic rename is recoverable without any
                # rebuild. Validate every immutable byte before publication.
                from gpt_trace_transport.local_templates import verify_manifest, verify_local_validation
                from workstation_broker.preparation import _check_explored_generation
                from types import SimpleNamespace
                manifest = verify_manifest(staged, job["compatibility"], source_root=ROOT)
                verify_local_validation(staged, manifest, expected=job["compatibility"])
                manager = SimpleNamespace(base=BASE, template_root=TEMPLATES, source_root=ROOT)
                return install_generation(staged, target_root, manifest,
                    lambda final, generation: _check_explored_generation(
                        manager, generation, publication, args.operation_id))
            print("resuming verified host preparation " + args.operation_id, flush=True)
        else:
            staged.mkdir(mode=0o755)
            atomic_json(staged / "build-identity.json", identity)
        checkpoints = staged / ".checkpoints"
        checkpoints.mkdir(mode=0o700, exist_ok=True)
        from gpt_trace_transport.local_templates import safe
        safe(checkpoints, directory=True)
        historical_stages = (_compatible_stage_candidates(target_root, staged, identity)
                             + _sealed_generation_donors(target_root, identity))
        migration_path = checkpoints / 'common-native-migration.json'
        common_migration = None
        if migration_path.exists() or migration_path.is_symlink():
            record = json.loads(safe(migration_path, immutable=True).read_bytes())
            if (set(record) != {'schema', 'from', 'to', 'previous_apt_inputs_sha256', 'previous_os'}
                    or record.get('schema') != 1 or record.get('to') != identity['pool_inputs_sha256']
                    or any(SHA.fullmatch(str(record.get(key))) is None for key in ('from', 'previous_apt_inputs_sha256'))):
                raise RuntimeError('invalid common native migration journal')
            common_migration = record
        if job["compatibility"].get("task_runtime_schema") != TASK_RUNTIME_SCHEMA:
            raise RuntimeError("task runtime schema differs between preparation contract and builder")
        scratch_root = target_root / ".scratch"
        scratch_root.mkdir(mode=0o700, exist_ok=True)
        safe(scratch_root, directory=True)

        def read_checkpoint(name):
            path = checkpoints / name
            return json.loads(safe(path, immutable=True).read_text()) if path.exists() else None

        def write_checkpoint(name, data):
            atomic_json(checkpoints / name, data)

        log = staged / "host-build.log"
        margin = args.free_space_gib * 1024**3
        free_space(staged, margin)

        def cmd(*argv, **kw):
            command(*argv, log=log, monitor=staged, margin=margin, **kw)

        def guest_json(image, path):
            return json.loads(capture("virt-cat", "-a", str(image), path))

        def guest_json_optional(image, path):
            result = subprocess.run(["virt-cat", "-a", str(image), path], capture_output=True,
                                    timeout=180, check=False)
            if result.returncode != 0:
                return None
            try:
                return json.loads(result.stdout)
            except (ValueError, UnicodeError):
                return None

        def generic_guest_complete(image):
            proof = subprocess.run(["virt-cat", "-a", str(image), "/etc/gpt-trace-image-build-complete"],
                                   capture_output=True, timeout=180, check=False)
            return proof.returncode == 0 and proof.stdout.strip() == b"ok"

        def completion_matches(image, path, expected):
            # The generic marker is inherited by every QCOW2 overlay, so it is
            # never sufficient on its own.  A stage-specific proof must also be
            # present and exactly match this build step.
            return generic_guest_complete(image) and guest_json_optional(image, path) == expected

        def overlay(image, backing):
            relative = os.path.relpath(backing, image.parent) if backing != BASE else str(BASE)
            cmd("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", relative, image.name,
                str(args.virtual_gib) + "G", cwd=image.parent)

        from gpt_trace_transport.workspace import Workspace, durable_file

        def validate_workspace_image(image, backing):
            validate_workspace_backing(image, backing, base=BASE,
                image_info=lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))))

        def reset_scratch_overlay(workspace, backing):
            return workspace.allocate(backing, create=overlay, validate_image=validate_workspace_image)

        def preserve_rejected_workspace(image, logical, scope, evidence_dir):
            from gpt_trace_transport.resource_lifecycle import preserve_rejected_workspace as retain
            return retain(BASE.parent, image, logical, scope, evidence_dir,
                          timeout=_versioned_host_subprocess_timeout())

        def runtime_upload_arguments():
            return [
                "--upload", str(GUEST) + ":/opt/swe-gym-lite/runtime.py",
                "--upload", str(GUEST.with_name("task_sources.py")) + ":/opt/swe-gym-lite/task_sources.py",
                "--upload", str(GUEST.with_name("os_packages.py")) + ":/opt/swe-gym-lite/os_packages.py",
                "--upload", str(GUEST.with_name("target_environment.py")) + ":/opt/swe-gym-lite/target_environment.py",
            ]

        template_bundle_uploads = None

        def provision(image, boot, payload=None, *, completion=None,
                      cache_disk=None, serial_log=None, refresh_runtime=False, extra_uploads=()):
            nonlocal template_bundle_uploads
            if template_bundle_uploads is None:
                template_bundle_uploads = template_bundle_upload_arguments(
                    scratch_root, guest_json(BASE, "/opt/gpt-trace/bundle/guest-contract.json"),
                    golden.guest_contract())
            boot_file = staged / "firstboot.sh"
            token = hashlib.sha256((publication["manifest_sha256"] + uuid.uuid4().hex).encode()).hexdigest()
            boot = ("export GPT_TRACE_NATIVE_ROUND=" + shlex.quote(token) + "\n"
                    "rm -f /opt/swe-gym-lite/native-requirements.json\n" + boot)
            boot_file.write_text(firstboot(boot, shared_warm_cache=cache_disk is not None, memory_probe=True))
            argv = ["virt-customize", "--no-network", "-a", str(image)]
            if payload is not None:
                _inject_payload(image, payload, scratch_root, cmd)
            if refresh_runtime:
                argv += runtime_upload_arguments()
            cmd(*argv, *extra_uploads, *template_bundle_uploads, *template_golden_isolation_arguments(),
                "--firstboot", str(boot_file))
            memory_mb, vcpus = guest_resources()
            print(f"Execution host preparation VM: RAM={memory_mb} MiB, vCPUs={vcpus}, image={image.name}", flush=True)
            argv = [qemu_system_binary(), "-machine", "accel=kvm", "-cpu", "host",
                    "-m", str(memory_mb), "-smp", str(vcpus),
                    "-device", "virtio-balloon-pci,free-page-reporting=on",
                    "-drive", f"file={image},format=qcow2,if=virtio,cache=none,discard=unmap"]
            if cache_disk is not None:
                argv += ["-drive", f"file={cache_disk},format=qcow2,if=virtio,cache=none,discard=unmap"]
            argv += ["-nic", "none"]
            if serial_log is None:
                serial_log = image.with_name(image.name + ".serial.log")
            serial_log.parent.mkdir(parents=True, exist_ok=True)
            serial_log.unlink(missing_ok=True)
            print("live guest phase log: " + str(serial_log), flush=True)
            watch = golden._GuestProvisionWatch(_versioned_host_subprocess_timeout(),
                prefix=b"GPTTRACE_TEMPLATE ", description="template guest", allow_pause=True)
            def check_native_request():
                request = guest_json_optional(image, "/opt/swe-gym-lite/native-requirements.json")
                if request is None:
                    return
                if (not isinstance(request, dict) or set(request) != {"schema", "round", "requirements"}
                        or request["schema"] != 1):
                    raise RuntimeError("invalid target native requirement report")
                if request["round"] != token:
                    return
                raise NativeResolutionRequired(request["requirements"])
            try:
                with tempfile.TemporaryDirectory(prefix='gpttrace-memory-', dir='/run') as telemetry:
                    cmd(*argv, *memory_probe_arguments(Path(telemetry) / 'guest.sock', controller=True),
                        "-device", "virtio-rng-pci", "-display", "none", "-serial", "file:" + str(serial_log),
                        "-monitor", "none", "-no-reboot", tail_file=serial_log, watch=watch)
            except (RuntimeError, TimeoutError, ValueError) as exc:
                check_native_request()
                raise RuntimeError(str(exc) + "\nfirstboot diagnostics:\n" + guest_failure_diagnostics(image)) from exc
            if not generic_guest_complete(image):
                check_native_request()
                raise RuntimeError("guest build completion proof is missing; "
                                   "firstboot diagnostics:\n" + guest_failure_diagnostics(image))
            if completion is not None:
                path, expected = completion
                if guest_json_optional(image, path) != expected:
                    raise RuntimeError("guest stage-specific completion proof is missing or differs: " + path)

        def refresh_overlay_runtime(image):
            _require_private_image(image)
            original_mode = stat.S_IMODE(image.stat().st_mode)
            image.chmod(0o600)
            try:
                cmd("virt-customize", "--no-network", "-a", str(image),
                    *runtime_upload_arguments(), *template_golden_isolation_arguments())
            finally:
                image.chmod(original_mode)

        def historical_files(relative):
            for old in historical_stages:
                source = old / relative
                if not source.exists():
                    continue
                try:
                    yield safe(source, immutable=True)
                except (OSError, ValueError):
                    continue

        def mirror_for(url, name):
            """Reuse the verified host Git pool: no external Git operations here."""
            canonical = repository_from_url(url)
            source_name = canonical.replace('/', '_') + '.git'
            source = dependency_pool / 'git' / source_name
            if not source.is_dir():
                source = dependency_pool / 'git-extra' / source_name
            if source.is_symlink() or not source.is_dir():
                raise RuntimeError('host Git acquisition omitted '+canonical)
            path = cache_root / name
            if path.is_symlink() or (path.exists() and path.stat().st_uid != 0):
                raise RuntimeError('untrusted host mirror')
            if not path.exists():
                copy_git_mirror(source, path)
            else:
                # Pull only from the immutable local pool, never from origin.
                refs = capture("git", "--git-dir", str(source), "for-each-ref", "--format=%(refname)").decode().splitlines()
                if not refs or any(not ref.startswith("refs/") for ref in refs):
                    raise RuntimeError("immutable Git mirror has invalid local refs")
                policy = tomllib.loads((ROOT / "config/preparation.toml").read_text())["acquisition"]
                batch = policy["git_fetch_batch_size"]
                if type(batch) is not int or batch < 1:
                    raise RuntimeError("invalid Git ref import batch size")
                for offset in range(0, len(refs), batch):
                    mappings = ["+" + ref + ":refs/remotes/pool/" + ref.removeprefix("refs/")
                                for ref in refs[offset:offset + batch]]
                    cmd("git", "--git-dir", str(path), "fetch", "--atomic", "--no-tags",
                        "--no-write-fetch-head", str(source), *mappings)
            return path

        def submodule_mirror(url, commit):
            return local_submodule_mirror(url, commit, dependency_pool, cache_root,
                                          repository_from_url=repository_from_url, command=cmd)

        def task_boot(item, artifact, scope, *, mode):
            # Only this item/source/cache ever enters this scratch disk.
            lines = [
                "import runpy,json",
                "module=runpy.run_path('/opt/swe-gym-lite/runtime.py')",
                "item=json.load(open('/opt/swe-gym-task/item.json'))",
                "artifact=" + repr({**artifact, "path": "/opt/swe-gym-task/source.tar.gz"}),
            ]
            if mode in {"warm", "warm-recover"}:
                completion = {"schema": TASK_RUNTIME_SCHEMA, "kind": "task-warm",
                              "logical_task_id": item["instance_id"], "cache_format": 2, "scope": scope}
                if mode == "warm":
                    lines += [
                        "module['install_recipe_wheelhouse']()",
                        "module['warm_task'](item,artifact,common_identity=" + repr({
                            "golden_sha256": job["compatibility"]["golden_sha256"],
                            "pool_inputs_sha256": identity["pool_inputs_sha256"],
                            "runtime_sha256": digest(GUEST),
                        }) + ")",
                        "proof=module['export_setup_cache'](item,'/opt/swe-gym-task/setup-cache.tar.gz')",
                        "json.dump(proof,open('/opt/swe-gym-task/cache-proof.json','w'),sort_keys=True)",
                        "json.dump(" + repr(completion) + ",open('" + TASK_COMPLETION + "','w'),sort_keys=True)",
                    ]
                else:
                    lines += [
                        "from pathlib import Path",
                        "Path(" + repr(TASK_COMPLETION) + ").unlink(missing_ok=True)",
                        "reusable=module['warm_task_ready'](item)",
                        "json.dump({'reusable':bool(reusable)},open('/opt/swe-gym-task/recovery.json','w'),sort_keys=True)",
                        "if reusable:",
                        "    proof=module['export_setup_cache'](item,'/opt/swe-gym-task/setup-cache.tar.gz')",
                        "    json.dump(proof,open('/opt/swe-gym-task/cache-proof.json','w'),sort_keys=True)",
                        "    json.dump(" + repr(completion) + ",open('" + TASK_COMPLETION + "','w'),sort_keys=True)",
                    ]
            else:
                raise ValueError("unknown task boot mode: " + str(mode))
            body = "\n".join(lines) + "\n"
            wrapped = task_boot_program(body, item['instance_id'], scope)
            return wrapped, completion


        try:
            inputs_root = staged / "build-inputs"
            inputs_root.mkdir(exist_ok=True)
            # The preparation-only prefix is derived from the authenticated
            # contract and pinned upstream producer. No evaluator dataset or
            # networked runner container is required on the execution host.
            report("Collecte des métadonnées sources")
            source_builder = load_module("swegym_pinned_build_inputs", GUEST.with_name("harness.py"))
            inputs = source_builder.build_inputs()
            input_file = inputs_root / "inputs.json"
            if input_file.exists() or input_file.is_symlink():
                if json.loads(safe(input_file).read_bytes()) != inputs:
                    raise RuntimeError("persisted build inputs differ from pinned preparation contract")
            else:
                atomic_json(input_file, inputs)
            pins = json.loads(PINS.read_text())
            if inputs["pins"] != pins or pins["recipe_version"] != 2 or pins["schema_version"] != 2:
                raise RuntimeError("host/fetch container recipe differs; rebuild the runner image")
            repos_set = sorted({item["repo"] for item in inputs["tasks"].values()})
            for repo_index, repo in enumerate(repos_set):
                report("Import des dépôts", repo_index, len(repos_set), "dépôts", repo)
                mirror = cache_root / (repo.replace("/", "_") + ".git")
                bases = [row["base_commit"] for row in inputs["tasks"].values() if row["repo"] == repo]
                if mirror.is_dir() and not mirror.is_symlink() and mirror.stat().st_uid == 0 and all(
                        subprocess.run(["git", "--git-dir", str(mirror), "cat-file", "-e", sha + "^{commit}"],
                            capture_output=True, timeout=60).returncode == 0 for sha in bases):
                    continue
                mirror_for("https://github.com/" + repo + ".git", repo.replace("/", "_") + ".git")
            report("Import des dépôts", len(repos_set), len(repos_set), "dépôts")
            verify_sources(inputs, cache_root)
            source_folder, cache_folder, wheel_cas, audit = (staged / "sources", staged / "setup-caches",
                                                               staged / "wheel-cas", staged / "audit")
            for folder in (source_folder, cache_folder, wheel_cas, audit): folder.mkdir(exist_ok=True)
            shared_wheel_pool = cache_root / "wheels"
            shared_wheel_pool.mkdir(mode=0o700, exist_ok=True)
            safe(shared_wheel_pool, directory=True)
            artifacts, mapping = {}, {}

            def checked_wheel_files(value):
                if not isinstance(value, dict) or len(value) > 4096:
                    raise RuntimeError("invalid task wheel manifest")
                checked = {}
                for name, record in sorted(value.items()):
                    if (not isinstance(name, str) or not name or name in {".", ".."} or
                            name != Path(name).name or "/" in name or "\\" in name or "\x00" in name):
                        raise RuntimeError("invalid task wheel filename")
                    if (not isinstance(record, dict) or set(record) != {"sha256", "size"} or
                            re.fullmatch(r"[0-9a-f]{64}", str(record.get("sha256"))) is None or
                            type(record.get("size")) is not int or not 0 <= record["size"] <= 2**43):
                        raise RuntimeError("invalid task wheel integrity record")
                    checked[name] = {"sha256": record["sha256"], "size": record["size"]}
                return checked

            def verify_wheel_object(path, sha, size):
                return (path.is_file() and not path.is_symlink() and path.stat().st_size == size and
                        digest(path) == sha)

            def import_wheel_cas(image, logical, proof):
                if proof.get("cache_format") != 2:
                    raise RuntimeError("warm task did not produce content-addressed setup cache")
                wheels = checked_wheel_files(proof.get("wheel_files"))
                unique = {}
                for record in wheels.values():
                    previous = unique.setdefault(record["sha256"], record["size"])
                    if previous != record["size"]:
                        raise RuntimeError("wheel SHA-256 size collision")
                for sha, size in unique.items():
                    current, persistent = wheel_cas / sha, shared_wheel_pool / sha
                    if current.exists() and not verify_wheel_object(current, sha, size):
                        raise RuntimeError("current wheel object changed; preserved")
                    if persistent.exists():
                        if not verify_wheel_object(persistent, sha, size):
                            raise RuntimeError("persistent wheel pool object changed; preserved")
                        if not current.exists():
                            os.link(persistent, current)
                missing = {sha: size for sha, size in unique.items()
                           if not verify_wheel_object(wheel_cas / sha, sha, size)}
                if not missing:
                    return wheels
                with tempfile.TemporaryDirectory(dir=cache_folder, prefix=".wheel-export-") as temporary:
                    cmd("virt-copy-out", "-a", str(image),
                        "/opt/swe-gym-lite/wheelhouse/" + logical, temporary)
                    exported = Path(temporary) / logical
                    if exported.is_symlink() or not exported.is_dir():
                        raise RuntimeError("task wheel export is missing")
                    actual = {path.name for path in exported.iterdir()}
                    if actual != set(wheels):
                        raise RuntimeError("task wheel export population differs from proof")
                    for filename, record in wheels.items():
                        source = exported / filename
                        sha, size = record["sha256"], record["size"]
                        if not verify_wheel_object(source, sha, size):
                            raise RuntimeError("task wheel changed during export")
                        target = wheel_cas / sha
                        if target.exists():
                            if not verify_wheel_object(target, sha, size):
                                raise RuntimeError("persisted wheel CAS object changed")
                            continue
                        source.chmod(0o444)
                        persistent = shared_wheel_pool / sha
                        if persistent.exists():
                            if not verify_wheel_object(persistent, sha, size):
                                raise RuntimeError("persistent wheel pool conflict; preserved")
                        else:
                            os.link(source, persistent)
                        os.link(persistent, target)
                        with target.open("rb") as stream:
                            os.fsync(stream.fileno())
                    from gpt_trace_transport.local_templates import sync_directory
                    sync_directory(shared_wheel_pool)
                    fd = os.open(wheel_cas, os.O_DIRECTORY)
                    try: os.fsync(fd)
                    finally: os.close(fd)
                return wheels

            for task_index, (logical, item) in enumerate(sorted(inputs["tasks"].items(), key=lambda row: (row[1]["repo"], row[1]["env_hash"], row[0]))):
                report("Archives des tâches", task_index, len(inputs["tasks"]), "tâches", logical)
                free_space(staged, margin)
                key = tools.artifact_id("task_source", logical)
                output = source_folder / (key + ".tar.gz")
                record = read_checkpoint("source-" + key + ".json")
                if record is not None:
                    tools.validate_artifact(item, output, record)
                    print("reused verified source: " + logical, flush=True)
                else:
                    if not output.exists():
                        relative_source = Path("sources") / (key + ".tar.gz")
                        for donor in historical_files(relative_source):
                            os.link(donor, output)
                            try:
                                with tempfile.TemporaryDirectory(dir=output.parent, prefix=".recover-source-") as temporary:
                                    checkout = Path(temporary) / "checkout"
                                    integrity = {"sha256": digest(output), "size": output.stat().st_size}
                                    tools.extract(output, checkout, **integrity)
                                    proof = tools.validate_checkout(checkout, item["base_commit"])
                                record = {**integrity, "kind": "task_source", "logical_task_id": item["instance_id"],
                                    "allowed_template_id": item["template_id"],
                                    "source_identity": {name: item[name] for name in ("instance_id", "repo", "base_commit")},
                                    "validation": proof}
                                tools.validate_artifact(item, output, record)
                            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                                output.unlink(missing_ok=True)
                                record = None
                                continue
                            output.chmod(0o444)
                            write_checkpoint("source-" + key + ".json", record)
                            print("reused compatible historical source: " + logical, flush=True)
                            break
                    if record is None and output.exists():
                        if output.is_symlink() or not output.is_file():
                            raise RuntimeError("unsafe orphan task source archive; preserved")
                        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".recover-source-") as temporary:
                            checkout = Path(temporary) / "checkout"
                            integrity = {"sha256": digest(output), "size": output.stat().st_size}
                            tools.extract(output, checkout, **integrity)
                            proof = tools.validate_checkout(checkout, item["base_commit"])
                        record = {**integrity, "kind": "task_source", "logical_task_id": item["instance_id"],
                            "allowed_template_id": item["template_id"],
                            "source_identity": {name: item[name] for name in ("instance_id", "repo", "base_commit")},
                            "validation": proof}
                        tools.validate_artifact(item, output, record)
                        output.chmod(0o444)
                        write_checkpoint("source-" + key + ".json", record)
                        print("recovered orphan verified source: " + logical, flush=True)
                    if record is None:
                        try:
                            record = tools.build_artifact(item, cache_root / (item["repo"].replace("/", "_") + ".git"), output,
                                                          submodule_mirror=submodule_mirror)
                        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                            raise RuntimeError("task source " + logical + ": " + str(exc)) from exc
                        output.chmod(0o444)
                        tools.validate_artifact(item, output, record)
                        write_checkpoint("source-" + key + ".json", record)
                artifacts[key] = {**record, "path": output.relative_to(staged).as_posix()}
                mapping[logical] = {"template_id": item["template_id"], "task_source": key,
                                    "setup_cache": tools.artifact_id("setup_cache", logical)}

            report("Archives des tâches", len(inputs["tasks"]), len(inputs["tasks"]), "tâches")
            report("Préparation des paquets système")
            # Golden provenance exposes kali-last-snapshot, a mutable alias,
            # not an immutable snapshot ID. Resolve in one persistent resumable
            # resolver volume; never recreate it merely because a host copy-out
            # was interrupted.
            closure_sha = identity["apt_inputs_sha256"]
            status_sha = rows["golden_dpkg_status_sha256"]
            if SHA.fullmatch(status_sha) is None:
                raise RuntimeError("invalid golden dpkg status identity in APT closure")
            validation_sha = identity["apt_validation_sha256"]
            legacy_resolver = cache_root / ("os-resolver-" + validation_sha + ".qcow2")
            resolver_workspace = Workspace(BASE.parent, legacy_resolver.with_name(legacy_resolver.stem + '.active.qcow2'),
                                           {'kind': 'os-resolver', 'identity': validation_sha})
            resolver_workspace.reconcile(validate_image=validate_workspace_image)
            for journal in cache_root.glob(legacy_resolver.stem + '*.qcow2.lease.json'):
                image = journal.with_name(journal.name.removesuffix('.lease.json'))
                if image == resolver_workspace.image:
                    continue
                if image != legacy_resolver and not re.fullmatch(
                        re.escape(legacy_resolver.stem) + r'\.retry-[1-9][0-9]*' + re.escape(legacy_resolver.suffix), image.name):
                    raise RuntimeError('unclassified OS resolver lease: ' + str(journal))
                Workspace(BASE.parent, image, {'kind': 'os-resolver', 'identity': validation_sha}).reconcile(
                    validate_image=validate_workspace_image)
            from gpt_trace_transport.result_store import ResultStore
            from gpt_trace_transport.local_templates import canonical
            results = ResultStore(BASE.parent)
            resolver_key = hashlib.sha256(canonical({
                'apt_validation_sha256': validation_sha,
                'golden_sha256': identity['compatibility']['golden_sha256'],
                'source_fingerprint': inputs['source_fingerprint'],
                'validator_sha256': digest(GUEST.with_name('os_packages.py')),
            })).hexdigest()
            retained_os = results.find('os-validation', resolver_key)
            os_parent = staged / "os"
            os_folder = os_parent / "swe-gym-os"
            resolver_completion = {"schema": 3, "kind": "os-resolver",
                "source_fingerprint": inputs["source_fingerprint"], "apt_validation_sha256": validation_sha}
            prior_os = (json.loads(safe(os_folder / "manifest.json").read_text())
                        if (os_folder / "manifest.json").is_file() else None)
            if prior_os is not None and prior_os.get('artifacts') != {name: record for name, (_, record) in apt_packages.items()}:
                if common_migration is None or prior_os != common_migration['previous_os']:
                    raise RuntimeError('persistent stage OS archive identities differ; preserved')
            resolver = None
            if retained_os is not None:
                proof = json.loads(safe(retained_os, immutable=True).read_bytes())
                if (set(proof) != {'completion', 'manifest'} or proof['completion'] != resolver_completion
                        or not os_validation_matches(proof['manifest'], rows, apt_packages)):
                    raise RuntimeError('cached OS validation differs from the signed closure')
                os_manifest = proof['manifest']
                print('reused verified OS validation result', flush=True)
            elif prior_os is not None and os_validation_matches(prior_os, rows, apt_packages):
                os_manifest = prior_os
                print("reused verified OS package closure", flush=True)
            else:
                _purge_apt_partial(staged)
                # Failed dpkg transactions are not resumable by deleting their
                # logs: a modified package database is no longer the golden.
                candidates = [resolver_workspace.image, legacy_resolver,
                              *sorted(cache_root.glob(legacy_resolver.stem + ".retry-*" + legacy_resolver.suffix))]
                resolver_ready = False
                pristine = None
                for candidate in candidates:
                    if candidate.is_symlink() or (candidate.exists() and not candidate.is_file()):
                        raise RuntimeError("unsafe persistent OS resolver volume; preserved")
                    if not candidate.exists():
                        continue
                    if completion_matches(candidate, RESOLVER_COMPLETION, resolver_completion):
                        resolver, resolver_ready = candidate, True
                        break
                    if hashlib.sha256(capture("virt-cat", "-a", str(candidate), "/var/lib/dpkg/status")).hexdigest() == status_sha:
                        pristine = candidate
                if not resolver_ready:
                    if pristine is not None:
                        resolver = pristine
                    else:
                        if resolver_workspace.image.exists():
                            # No completed proof and dpkg no longer has the pristine
                            # target state. The signed input archives are retained
                            # on the host; export the failed transaction evidence.
                            failed = cache_root / ('os-resolver-' + resolver_key + '-failed-' + uuid.uuid4().hex + '.json')
                            status = capture('virt-cat', '-a', str(resolver_workspace.image), '/var/lib/dpkg/status')
                            log_bytes = capture('virt-cat', '-a', str(resolver_workspace.image), '/var/log/swe-gym-lite-builder.log')
                            atomic_json(failed, {'schema': 1, 'completion': resolver_completion,
                                'dpkg_status': status.decode('utf-8'), 'log': log_bytes.decode('utf-8', errors='replace'),
                                'reason': 'uncommitted modified dpkg transaction'})
                            resolver_workspace.retire(failed, validate_image=validate_workspace_image)
                        resolver = reset_scratch_overlay(resolver_workspace, BASE)
                if not resolver_ready:
                    # resolve() is intentionally not idempotent.  Keep the QCOW2
                    # volume itself and clear only its incomplete guest scratch.
                    cmd("virt-customize", "--no-network", "-a", str(resolver),
                        "--run-command", "rm -rf /opt/swe-gym-os /opt/swe-gym-os-helper " + RESOLVER_COMPLETION)
                    os_payload = staged / "swe-gym-os-helper"
                    if os_payload.exists():
                        shutil.rmtree(os_payload)
                    os_payload.mkdir()
                    shutil.copyfile(GUEST.with_name("os_packages.py"), os_payload / "os_packages.py")
                    artifact_root = os_payload / "artifacts"
                    artifact_root.mkdir()
                    for name, (archive, _) in sorted(apt_packages.items()):
                        os.link(archive, artifact_root / name)
                    packages = {name: record for name, (_, record) in apt_packages.items()}
                    (artifact_root / "acquired.json").write_text(json.dumps({
                        "requested":rows["requested"], "artifacts":packages,
                        "native_headers":rows.get("native_discovery", {}).get("providers", {})},sort_keys=True))
                    resolver_boot = "/usr/bin/python3 - <<'PY_GUEST'\nimport runpy,json\n"
                    resolver_boot += "module=runpy.run_path('/opt/swe-gym-os-helper/os_packages.py')\n"
                    resolver_boot += "module['resolve_from_pool']('/opt/swe-gym-os','/opt/swe-gym-os-helper/artifacts')\n"
                    resolver_boot += "module['require_build_tools']('/opt/swe-gym-lite')\n"
                    resolver_boot += "json.dump(" + repr(resolver_completion) + ",open('" + RESOLVER_COMPLETION + "','w'),sort_keys=True)\nPY_GUEST\n"
                    provision(resolver, resolver_boot, os_payload,
                        completion=(RESOLVER_COMPLETION, resolver_completion))
                    shutil.rmtree(os_payload)
                else:
                    print("reused verified persistent OS resolver volume", flush=True)
                os_manifest = guest_json(resolver, "/opt/swe-gym-os/manifest.json")
            if not os_validation_matches(os_manifest, rows, apt_packages):
                raise RuntimeError('resolver manifest differs from current signed provider evidence')
            if prior_os is not None and os_replay_identity(prior_os) != os_replay_identity(os_manifest):
                native_tools = load_module('swegym_os_additive_contract', GUEST.with_name('os_packages.py'))
                if (common_migration is None or prior_os != common_migration['previous_os']
                        or native_tools.additive_os_delta(prior_os, os_manifest) is None):
                    raise RuntimeError('identical OS inputs produced different installed inventories; preserved')
            os_parent.mkdir(exist_ok=True)
            os_folder.mkdir(exist_ok=True)
            bind_os_archives(os_folder, os_manifest, rows, apt_packages)
            atomic_json(os_folder / 'manifest.json', os_manifest)
            # Persist the small verified result, rather than a complete resolver
            # filesystem. A resumed build can retire the leaf after publication.
            if retained_os is None:
                with tempfile.TemporaryDirectory(prefix='.os-result-', dir=cache_root) as temporary:
                    result = Path(temporary) / 'result.json'
                    atomic_json(result, {'completion': resolver_completion, 'manifest': os_manifest})
                    retained_os = results.publish('os-validation', resolver_key, result, digest(result), size=result.stat().st_size)
            for candidate in (resolver_workspace.image, legacy_resolver,
                              *sorted(cache_root.glob(legacy_resolver.stem + '.retry-*' + legacy_resolver.suffix))):
                if not candidate.exists():
                    continue
                if (completion_matches(candidate, RESOLVER_COMPLETION, resolver_completion)
                        and guest_json(candidate, '/opt/swe-gym-os/manifest.json') == os_manifest):
                    owned = resolver_workspace if candidate == resolver_workspace.image else Workspace(
                        BASE.parent, candidate, {'kind': 'os-resolver', 'identity': validation_sha})
                    if owned.adopt_completed(BASE, validate_image=validate_workspace_image):
                        owned.retire(retained_os, validate_image=validate_workspace_image)

            # The OS closure is checked; APT's _apt-owned partial download
            # directory is neither a dependency nor a reusable checkpoint.
            _purge_apt_partial(staged)
            report("Construction du template commun")
            def archive_inputs():
                abi = load_module('swegym_conda_abi_contract', ROOT / 'scripts/conda_abi_lock.py')
                lock_source, lock_payload = abi.verify_pool_lock(ROOT, archives.root, pool_record)
                entry = archives.files[abi.EFFECTIVE_LOCK]
                archives.file(abi.EFFECTIVE_LOCK, entry['sha256'], entry['size'])
                for sha in lock_payload["artifacts"]:
                    archives.archive(sha)
                bootstrap = pool_record["provenance"]["bootstrap"]["miniconda-installer"]
                if MINICONDA_SHA256 not in bootstrap:
                    raise RuntimeError("Miniconda bootstrap absent from dependency pool")
                archives.archive(MINICONDA_SHA256)
                npm_shas = {sha for category, groups in pool_record["provenance"].items()
                            if category.startswith("npm") for hashes in groups.values() for sha in hashes}
                npm_urls = [{"url": url, "sha256": sha} for url, sha in sorted(pool_record["url_index"].items())
                            if sha in npm_shas and urlparse(url).scheme == "https"]
                if npm_shas != {row["sha256"] for row in npm_urls}:
                    raise RuntimeError("npm dependency has no recorded download URL")
                for sha in npm_shas:
                    archives.archive(sha)
                provenance = common_archive_provenance(lock_payload, {}, npm_urls,
                                                       archives.sizes, MINICONDA_SHA256)
                return lock_source, lock_payload, npm_urls, provenance

            archive_data = None
            common = staged / "common.qcow2"
            # Bind the import before copying. Never edit an old completed common:
            # repository images and task scratch overlays may still depend on it.
            donor_record = read_checkpoint('common-completed-donor.json')
            if not common.exists() and not common.is_symlink():
                candidates = historical_stages
                if donor_record is not None:
                    relative = Path(donor_record['folder'])
                    if relative.is_absolute() or '..' in relative.parts:
                        raise RuntimeError('unsafe completed common donor journal')
                    candidates = [target_root / relative]
                donor = None
                if candidates:
                    archive_data = archive_inputs()
                    donor = _completed_common_candidate(candidates, identity, os_manifest,
                        archive_provenance=archive_data[-1], completion_matches=completion_matches, guest_json=guest_json,
                        image_info=lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))))
                if donor is None and donor_record is not None:
                    raise RuntimeError('recorded completed common donor is no longer compatible; preserved')
                if donor is not None:
                    same, folder, prior, previous_os, expected_sha = donor
                    record = {'schema': 1, 'folder': folder.relative_to(target_root).as_posix(),
                              'prior': prior, 'previous_os': previous_os, 'sha256': expected_sha}
                    if donor_record is not None and donor_record != record:
                        raise RuntimeError('completed common donor changed during import; preserved')
                    if donor_record is None:
                        write_checkpoint('common-completed-donor.json', record)
                    donor_record = record
                    donor_image = folder / 'common.qcow2'
                    exact = same and guest_json(donor_image, '/opt/swe-gym-lite/os-manifest.json') == os_manifest
                    _import_completed_common(donor_image, common, expected_sha, exact=exact,
                        base=BASE, image_info=lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))),
                        create=overlay)
                    print('imported verified completed common: ' + str(folder), flush=True)
            if donor_record is not None:
                prior, previous_os = donor_record['prior'], donor_record['previous_os']
                cmd('qemu-img', 'check', str(common))
                if prior['pool_inputs_sha256'] != identity['pool_inputs_sha256']:
                    journal = {'schema': 1, 'from': prior['pool_inputs_sha256'],
                               'to': identity['pool_inputs_sha256'], 'previous_apt_inputs_sha256': prior['apt_inputs_sha256'],
                               'previous_os': previous_os}
                    if common_migration is not None and common_migration != journal:
                        raise RuntimeError('completed common import conflicts with native migration journal')
                    if common_migration is None:
                        write_checkpoint('common-native-migration.json', journal)
                        common_migration = journal
                # The imported volume and, when required, the migration journal
                # are now durable. The import receipt must not follow a later
                # in-place migration to a different pool identity.
                (checkpoints / 'common-completed-donor.json').unlink()
                from gpt_trace_transport.local_templates import sync_directory
                sync_directory(checkpoints)
            initial_common = not common.exists()
            if not initial_common or common.is_symlink():
                _common_chain(common, BASE, lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))), immutable=False)
            common_completion = {"schema": 3, "kind": "common",
                "template_abi": job["compatibility"]["template_abi"],
                "source_fingerprint": inputs["source_fingerprint"],
                "pool_inputs_sha256": identity["pool_inputs_sha256"]}
            common_ready = not initial_common and completion_matches(common, COMMON_COMPLETION, common_completion)
            if common_ready and guest_json(common, '/opt/swe-gym-lite/os-manifest.json') != os_manifest:
                # Provider evidence may change without changing any archive.
                # Revalidate it in the target rather than accepting stale proof.
                if os_replay_identity(guest_json(common, '/opt/swe-gym-lite/os-manifest.json')) != os_replay_identity(os_manifest):
                    raise RuntimeError('completed common has another installed OS identity')
                common_ready = False
            input_completion = {**common_completion, "kind": "common-inputs",
                "apt_inputs_sha256": closure_sha}
            marker_line = "json.dump(" + repr(common_completion) + ",open('" + COMMON_COMPLETION + "','w'),sort_keys=True)\n"
            payload = staged / "swe-gym-build"
            _discard(payload)

            def make_payload(mode, lock_source, lock_payload, npm_urls, provenance):
                payload.mkdir()
                if mode == "bootstrap":
                    for name in ("runtime.py", "task_sources.py", "os_packages.py", "target_environment.py"):
                        shutil.copyfile(GUEST if name == "runtime.py" else GUEST.with_name(name), payload / name)
                    atomic_json(payload / "environments.json", {"environments": inputs["environments"]})
                    shutil.copyfile(lock_source, payload / "conda-lock.json")
                    conda_root = payload / "conda-artifacts"
                    conda_root.mkdir()
                    for sha, artifact in sorted(lock_payload["artifacts"].items()):
                        filename = Path(str(artifact["url"])).name
                        if not filename or filename in {".", ".."}:
                            raise RuntimeError("invalid locked Conda archive filename")
                        target = conda_root / sha / filename
                        target.parent.mkdir(parents=True)
                        os.link(archives.archive(sha), target)
                    os_payload = payload / "os-artifacts"
                    os_payload.mkdir()
                    os.link(os_folder / "manifest.json", os_payload / "manifest.json")
                    for name, (source, _) in sorted(apt_packages.items()):
                        os.link(source, os_payload / name)
                    os.link(archives.archive(MINICONDA_SHA256), payload / "miniconda.sh")
                npm_root = payload / "npm-artifacts"
                npm_root.mkdir()
                for sha in sorted({row["sha256"] for row in npm_urls}):
                    os.link(archives.archive(sha), npm_root / sha)
                atomic_json(payload / "npm-pool.json", npm_urls)
                atomic_json(payload / "environment-cache-provenance.json", provenance)

            def common_marker(checkpoint):
                return ("template_step common-input-sync sync\n"
                        "/usr/bin/python3 - <<'PY_INPUTS'\nimport runpy\n"
                        "runpy.run_path('/opt/swe-gym-lite/runtime.py')['commit_common_inputs'](" + repr(checkpoint) + ")\n"
                        "PY_INPUTS\n")

            input_marker = common_marker(input_completion)
            bootstrap_marker = common_marker({**input_completion, "kind": "common-bootstrap"})
            npm_boot = r'''
/usr/bin/python3 - <<'PY_NPM'
import runpy
runpy.run_path('/opt/swe-gym-lite/runtime.py')['seed_pool_npm'](cleanup=False)
PY_NPM
''' + input_marker
            common_tail = r'''
template_step remove-build-payload rm -rf /opt/swe-gym-build /opt/swe-gym-lite/npm-artifacts
/usr/bin/python3 - <<'PY_GUEST'
import runpy,json
module=runpy.run_path('/opt/swe-gym-lite/runtime.py')
module['build_common'](json.load(open('/opt/swe-gym-lite/build-environments.json')))
json.dump(module['validate_isolation'](),open('/opt/swe-gym-lite/isolation-validation.json','w'))
''' + marker_line + "PY_GUEST\n"
            boot = r'''
mkdir -p /opt/swe-gym-lite
cp /opt/swe-gym-build/runtime.py /opt/swe-gym-build/task_sources.py /opt/swe-gym-build/os_packages.py /opt/swe-gym-build/target_environment.py /opt/swe-gym-lite/
cp /opt/swe-gym-build/environments.json /opt/swe-gym-lite/build-environments.json
cp /opt/swe-gym-build/conda-lock.json /opt/swe-gym-lite/conda-lock.json
mkdir -p /opt/swe-gym-lock
template_copy_files /opt/swe-gym-build/conda-artifacts /opt/swe-gym-lock
mkdir -p /opt/swe-gym-lite/caches/pip-index /opt/swe-gym-lite/npm-artifacts
template_copy_files /opt/swe-gym-build/npm-artifacts /opt/swe-gym-lite/npm-artifacts
cp /opt/swe-gym-build/npm-pool.json /opt/swe-gym-lite/npm-pool.json
cp /opt/swe-gym-build/os-artifacts/manifest.json /opt/swe-gym-lite/os-manifest.json
/usr/bin/python3 - <<'PY_GUEST'
import runpy,json
module=runpy.run_path('/opt/swe-gym-lite/os_packages.py')
manifest=json.load(open('/opt/swe-gym-lite/os-manifest.json'))
if module['installed']() != manifest['installed_after']:
    module['install']('/opt/swe-gym-build/os-artifacts',manifest)
else:
    module['install_private_libraries']('/opt/swe-gym-build/os-artifacts', manifest)
    module['_validate_installed_manifest'](manifest,compare_final=True)
PY_GUEST
''' + root_growth() + r'''
test ! -e /opt/miniconda3
template_step miniconda-bootstrap bash /opt/swe-gym-build/miniconda.sh -b -p /opt/miniconda3
cp /opt/swe-gym-build/environment-cache-provenance.json /opt/swe-gym-lite/
''' + bootstrap_marker + npm_boot + common_tail
            boot_resume = r'''
mkdir -p /opt/swe-gym-lite/caches/pip-index /opt/swe-gym-lite/npm-artifacts
template_copy_files /opt/swe-gym-build/npm-artifacts /opt/swe-gym-lite/npm-artifacts
cp /opt/swe-gym-build/npm-pool.json /opt/swe-gym-lite/npm-pool.json
cp /opt/swe-gym-build/environment-cache-provenance.json /opt/swe-gym-lite/
''' + bootstrap_marker + npm_boot + common_tail
            if common_ready:
                if os_replay_identity(guest_json(common, "/opt/swe-gym-lite/os-manifest.json")) != os_replay_identity(os_manifest):
                    raise RuntimeError("completed common QCOW2 uses another OS closure; explicit common reconstruction required")
                subprocess.run(["qemu-img", "check", str(common)], check=True, timeout=_versioned_host_subprocess_timeout())
                print("reused verified complete immutable common QCOW2", flush=True)
            else:
                if not initial_common:
                    _require_private_image(common)
                if archive_data is None:
                    archive_data = archive_inputs()
                lock_source, lock_payload, npm_urls, archive_provenance = archive_data

                def guest_directory(image, path):
                    return set(capture("virt-ls", "-a", str(image), path).decode().splitlines())

                def legacy_inputs_ready():
                    # Previous builders removed their staging payload only after
                    # APT, Miniconda, all archive copies and npm seeding succeeded.
                    # Require a committed environment as independent evidence
                    # that execution entered build_common after that boundary.
                    runtime = guest_directory(common, "/opt/swe-gym-lite")
                    if "environments" not in runtime:
                        return False
                    first = min(inputs["environments"])
                    files = guest_directory(common, "/opt/swe-gym-lite/environments")
                    if not {first + ".json", first + ".recipe.json"} <= files:
                        if any(name.endswith(".recipe.json") for name in files):
                            raise RuntimeError("historical Conda checkpoint sequence incomplete; preserved")
                        return False
                    expected = {"lock_sha256": digest(lock_source),
                                "transactions": len(lock_payload["environments"][first]["transactions"])}
                    if (guest_json(common, "/opt/swe-gym-lite/environments/" + first + ".recipe.json") != expected
                            or guest_json(common, "/opt/swe-gym-lite/build-environments.json") != {"environments": inputs["environments"]}
                            or hashlib.sha256(capture("virt-cat", "-a", str(common), "/opt/swe-gym-lite/conda-lock.json")).hexdigest() != digest(lock_source)
                            or os_replay_identity(guest_json(common, "/opt/swe-gym-lite/os-manifest.json")) != os_replay_identity(os_manifest)
                            or guest_json(common, "/opt/swe-gym-lite/npm-pool.json") != npm_urls
                            or guest_directory(common, "/opt/swe-gym-lite/caches/pip-index")
                            or not set(lock_payload["artifacts"]) <= guest_directory(common, "/opt/swe-gym-lock")):
                        raise RuntimeError("historical common input checkpoint differs; preserved")
                    if "environment-cache-provenance.json" in runtime:
                        prior_provenance = guest_json(common, "/opt/swe-gym-lite/environment-cache-provenance.json")
                        if prior_provenance.get("kind") == "verified-input-archives" and prior_provenance != archive_provenance:
                            raise RuntimeError("historical archive provenance differs; preserved")
                    return True

                migration_needed = False
                if common_migration is not None:
                    previous_os = common_migration['previous_os']
                    native_tools = load_module('swegym_os_additive_replay', GUEST.with_name('os_packages.py'))
                    if os_replay_identity(previous_os) == os_replay_identity(os_manifest):
                        delta = {}
                    else:
                        delta = native_tools.additive_os_delta(previous_os, os_manifest)
                        if delta is None:
                            raise RuntimeError('new installed OS closure is not a strict additive continuation')
                    old_input = guest_json(common, COMMON_INPUTS_COMPLETION)
                    old_manifest = guest_json(common, '/opt/swe-gym-lite/os-manifest.json')
                    expected_old_input = {**input_completion, 'pool_inputs_sha256': common_migration['from']}
                    expected_old_input['apt_inputs_sha256'] = common_migration['previous_apt_inputs_sha256']
                    if old_input == input_completion and os_replay_identity(old_manifest) == os_replay_identity(os_manifest):
                        pass
                    elif (old_input == expected_old_input and
                          os_replay_identity(old_manifest) in (os_replay_identity(previous_os), os_replay_identity(os_manifest))):
                        migration_needed = True
                    else:
                        raise RuntimeError('common guest migration identity differs; preserved')
                mode = ('native-additive' if migration_needed else common_input_mode(
                    common, input_completion, list_directory=guest_directory,
                    read_json=guest_json, legacy_ready=legacy_inputs_ready))
                uploads = ()
                if mode == 'native-additive':
                    if guest_json(common, '/opt/swe-gym-lite/environment-cache-provenance.json') != archive_provenance:
                        raise RuntimeError('common native migration changed non-APT archive provenance')
                    payload.mkdir()
                    os_payload = payload / 'os-artifacts'
                    os_payload.mkdir()
                    atomic_json(os_payload / 'previous.json', previous_os)
                    atomic_json(os_payload / 'manifest.json', os_manifest)
                    for name in sorted(delta):
                        os.link(apt_packages[name][0], os_payload / name)
                    selected_boot = """/usr/bin/python3 - <<'PY_APT_DELTA'
import json,runpy
from pathlib import Path
folder=Path('/opt/swe-gym-build/os-artifacts')
previous=json.loads((folder/'previous.json').read_bytes())
current=json.loads((folder/'manifest.json').read_bytes())
module=runpy.run_path('/opt/swe-gym-lite/os_packages.py')
if all(previous[key] == current[key] for key in ('schema_version','artifacts','installed_before','installed_after')):
    module['_validate_installed_manifest'](current,compare_final=True)
else:
    module['extend'](folder,previous,current)
runpy.run_path('/opt/swe-gym-lite/runtime.py')['_durable_json'](Path('/opt/swe-gym-lite/os-manifest.json'),current)
PY_APT_DELTA
""" + input_marker + common_tail
                    cmd('virt-customize', '--no-network', '-a', str(common),
                        '--run-command', 'rm -rf /opt/swe-gym-build')
                    selected_payload = payload
                elif mode in {"prepared", "legacy-prepared", "bootstrap-prepared"}:
                    if mode != "legacy-prepared":
                        if guest_json(common, "/opt/swe-gym-lite/environment-cache-provenance.json") != archive_provenance:
                            raise RuntimeError("common input provenance differs from verified pool")
                    else:
                        provenance_file = scratch_root / "common-archive-provenance.json"
                        atomic_json(provenance_file, archive_provenance)
                        uploads = ("--upload", str(provenance_file) + ":/opt/swe-gym-lite/environment-cache-provenance.json")
                    print("resuming common after completed archive integration: " + mode, flush=True)
                    selected_boot = ({"legacy-prepared": input_marker, "prepared": "",
                                      "bootstrap-prepared": npm_boot}[mode]) + common_tail
                    if mode == 'prepared' and guest_json(common, '/opt/swe-gym-lite/os-manifest.json') != os_manifest:
                        old_manifest = guest_json(common, '/opt/swe-gym-lite/os-manifest.json')
                        if os_replay_identity(old_manifest) != os_replay_identity(os_manifest):
                            raise RuntimeError('prepared common has another installed OS identity')
                        current_manifest = scratch_root / 'common-os-validation.json'
                        atomic_json(current_manifest, os_manifest)
                        uploads = (*uploads, '--upload', str(current_manifest) + ':/opt/swe-gym-lite/os-validation-input.json')
                        selected_boot = """/usr/bin/python3 - <<'PY_APT_VALIDATE'
import json,runpy
from pathlib import Path
path=Path('/opt/swe-gym-lite/os-validation-input.json')
manifest=json.loads(path.read_bytes())
runpy.run_path('/opt/swe-gym-lite/os_packages.py')['_validate_installed_manifest'](manifest,compare_final=True)
runpy.run_path('/opt/swe-gym-lite/runtime.py')['_durable_json'](Path('/opt/swe-gym-lite/os-manifest.json'),manifest)
path.unlink()
PY_APT_VALIDATE
""" + selected_boot
                    selected_payload = None
                else:
                    if initial_common:
                        overlay(common, BASE)
                    image_info = common.stat()
                    injection_identity = {"inputs": input_completion,
                        "image": [image_info.st_dev, image_info.st_ino],
                        "runtime": {path.name: digest(path) for path in
                                    (GUEST, GUEST.with_name("task_sources.py"), GUEST.with_name("os_packages.py"),
                                     GUEST.with_name("target_environment.py"))},
                        "layout": digest(Path(__file__))}
                    injection_name = "common-payload-injected.json"
                    injected = read_checkpoint(injection_name)
                    guest_payload_present = not initial_common and "swe-gym-build" in guest_directory(common, "/opt")
                    same_injection = (isinstance(injected, dict) and injected.get("identity") == injection_identity
                                      and guest_payload_present)
                    if same_injection:
                        if (type(injected.get("completed")) is not int or type(injected.get("total")) is not int
                                or not 0 < injected["completed"] <= injected["total"]
                                or injected.get("mode") not in {"bootstrap", "resume-inputs"}):
                            raise RuntimeError("invalid persisted common injection checkpoint")
                        injection_mode = injected["mode"]
                        if mode == "bootstrap" and injection_mode != "bootstrap":
                            raise RuntimeError("common bootstrap checkpoint lost its installed prerequisites")
                    else:
                        injection_mode = mode
                    if not same_injection or injected["completed"] != injected["total"]:
                        make_payload(injection_mode, lock_source, lock_payload, npm_urls, archive_provenance)
                        batch_count = sum(1 for _ in _payload_batches(payload))
                        if same_injection and injected["total"] != batch_count:
                            raise RuntimeError("common injection batch layout changed")
                        if not same_injection and guest_payload_present:
                            cmd("virt-customize", "--no-network", "-a", str(common),
                                "--run-command", "rm -rf /opt/swe-gym-build")
                        def record_batch(completed, total):
                            write_checkpoint(injection_name, {"identity": injection_identity, "mode": injection_mode,
                                                              "completed": completed, "total": total})
                        common.chmod(0o600)
                        _inject_payload(common, payload, scratch_root, cmd,
                            completed_batches=injected["completed"] if same_injection else 0,
                            checkpoint=record_batch)
                        shutil.rmtree(payload)
                    else:
                        print("reused completely injected common payload", flush=True)
                    if mode == "bootstrap" and not initial_common:
                        # Before the first successful Miniconda bootstrap there
                        # cannot be an environment checkpoint. Keep staged input
                        # archives, and clear only the uncommitted runtime prefix.
                        cmd("virt-customize", "--no-network", "-a", str(common),
                            "--run-command", "rm -rf /opt/miniconda3 /opt/swe-gym-lite")
                    selected_payload = None
                    selected_boot = boot if mode == "bootstrap" else boot_resume
                    print("resuming common input stage: " + mode, flush=True)
                common.chmod(0o600)
                try:
                    selected_boot = 'rm -f ' + shlex.quote(COMMON_COMPLETION) + '\n' + selected_boot
                    provision(common, selected_boot, selected_payload,
                              completion=(COMMON_COMPLETION, common_completion),
                              refresh_runtime=mode != "bootstrap", extra_uploads=uploads)
                except NativeResolutionRequired:
                    from gpt_trace_transport.local_templates import file_signature
                    if (guest_json_optional(common, COMMON_INPUTS_COMPLETION) != input_completion
                            or guest_json_optional(common, COMMON_COMPLETION) is not None):
                        raise RuntimeError('native request did not leave a committed incomplete common; preserved')
                    write_checkpoint('common-native-pending.json', {
                        'schema': 1, 'pool_inputs_sha256': identity['pool_inputs_sha256'],
                        'image': list(file_signature(common)),
                        'os_manifest_sha256': digest(os_folder / 'manifest.json')})
                    raise
                except RuntimeError as exc:
                    if _transient_failure(exc):
                        raise RecoverableBuildError("transient guest download; common checkpoint retained: " + str(exc)) from exc
                    raise
            if stat.S_IMODE(common.stat().st_mode) != 0o444:
                _require_private_image(common)
                common.chmod(0o444)
            if payload.exists():
                _discard(payload)
            environments = {key: guest_json(common, "/opt/swe-gym-lite/environments/" + key + ".json") for key in inputs["environments"]}
            common_cache = guest_json(common, "/opt/swe-gym-lite/environment-cache-provenance.json")
            if not common_ready and common_cache != archive_provenance:
                raise RuntimeError("common archive provenance differs from verified inputs")
            atomic_json(audit / "environment-inventories.json", environments)
            atomic_json(audit / "environment-downloads.json", common_cache)
            common_validation = guest_json(common, "/opt/swe-gym-lite/isolation-validation.json")
            if common_validation != {"builder_mirrors": 0, "repo_mirrors": 0, "task_sources": 0, "checkouts": 0}:
                raise RuntimeError("common image leaked source state")

            # Preserve historical in-stage work volumes outside the generation.
            # Current scratch paths identify a specific task and recipe scope.
            for scratch_name in ("task-warm.qcow2",):
                legacy = staged / scratch_name
                current_scratch = scratch_root / scratch_name
                if legacy.exists() or legacy.is_symlink():
                    if legacy.is_symlink() or not legacy.is_file():
                        raise RuntimeError("unsafe legacy scratch volume; preserved")
                    if current_scratch.exists() or current_scratch.is_symlink():
                        raise RuntimeError("duplicate scratch QCOW2 volumes exist; preserved; only make throw_volumes may erase them")
                    legacy.chmod(0o600)
                    os.rename(legacy, current_scratch)
                    relative = os.path.relpath(common, current_scratch.parent)
                    cmd("qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2",
                        "-b", relative, str(current_scratch), timeout=_versioned_host_subprocess_timeout())
                    print("migrated persistent task scratch volume: " + scratch_name, flush=True)

            def scratch_uses_common(image):
                if image.is_symlink() or not image.is_file():
                    return False
                try:
                    info = json.loads(capture("qemu-img", "info", "--output=json", str(image)))
                except (OSError, ValueError, subprocess.SubprocessError):
                    return False
                backing_name = info.get("full-backing-filename") or info.get("backing-filename")
                if not backing_name:
                    return False
                backing_path = Path(backing_name) if Path(backing_name).is_absolute() else image.parent / backing_name
                if info.get("format") != "qcow2" or not backing_path.is_file() or not backing_path.samefile(common):
                    return False
                validate_workspace_backing(image, common, base=BASE,
                    image_info=lambda path: info if path == image else json.loads(capture('qemu-img', 'info', '--output=json', str(path))))
                return True

            def ensure_warm_cache_volume(task_slot):
                context = hashlib.sha256((identity['pool_inputs_sha256'] + task_slot).encode()).hexdigest()
                legacy = cache_root / ('task-warm-cache-' + context + '.qcow2')
                return shared_warm_cache_volume(cache_root, legacy, args.virtual_gib, command=cmd,
                    image_info=lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))))

            def ensure_cache_wheels(cache_record, stage):
                cache_format = cache_record.get("cache_format", 1)
                if type(cache_format) is not int:
                    raise RuntimeError("unsupported persisted setup-cache format")
                if cache_format == 1:
                    return
                if cache_format != 2:
                    raise RuntimeError("unsupported persisted setup-cache format")
                wheels = checked_wheel_files(cache_record.get("wheel_files"))
                unique = {}
                for record in wheels.values():
                    sha, size = record["sha256"], record["size"]
                    previous = unique.setdefault(sha, size)
                    if previous != size:
                        raise RuntimeError("wheel SHA-256 size collision")
                source_root = stage / "wheel-cas"
                for sha, size in unique.items():
                    source = source_root / sha
                    if not verify_wheel_object(source, sha, size):
                        raise RuntimeError("verified task wheel CAS object changed")
                    persistent = shared_wheel_pool / sha
                    if persistent.exists():
                        if not verify_wheel_object(persistent, sha, size):
                            raise RuntimeError("persistent wheel pool conflicts with historical checkpoint; preserved")
                    else:
                        os.link(source, persistent)
                    if stage == staged:
                        continue
                    target = wheel_cas / sha
                    if target.exists():
                        if not verify_wheel_object(target, sha, size):
                            raise RuntimeError("current wheel CAS conflicts with historical checkpoint; preserved")
                    else:
                        os.link(persistent, target)

            native_tools = load_module("swegym_task_native_compatibility", GUEST.with_name("os_packages.py"))

            variant_downloads = audit / "recipe-downloads"
            variant_downloads.mkdir(exist_ok=True)

            def recover_historical_task(logical, item, source_record, ckpt_name, variant_key, scope):
                if (checkpoints / ckpt_name).exists():
                    return False
                expected_relative = Path("setup-caches") / (variant_key + ".tar.gz")
                for old in historical_stages:
                    prior = json.loads(safe(old / "build-identity.json", immutable=True).read_bytes())
                    if prior.get("pool_inputs_sha256") != identity["pool_inputs_sha256"]:
                        if prior.get("recipe_inputs_sha256") != identity["recipe_inputs_sha256"]:
                            continue
                        prior_os_path = old / "os/swe-gym-os/manifest.json"
                        if not prior_os_path.is_file():
                            continue
                        prior_os = json.loads(safe(prior_os_path, immutable=True).read_bytes())
                        if not compatible_task_native_inputs(prior_os, os_manifest, item["env_hash"], native_tools):
                            continue
                    old_checkpoint = old / ".checkpoints" / ckpt_name
                    if not old_checkpoint.exists():
                        continue
                    try:
                        done = json.loads(safe(old_checkpoint, immutable=True).read_bytes())
                        cache_record = done["cache_record"]
                        if (done.get("logical_task_id") != logical or done.get("scope") != scope or
                                done.get("task_runtime_schema") != TASK_RUNTIME_SCHEMA or
                                cache_record.get("kind") != "setup_cache" or
                                cache_record.get("logical_task_id") != logical or
                                cache_record.get("allowed_template_id") != item["template_id"] or
                                cache_record.get("source_identity") != source_record["source_identity"] or
                                Path(cache_record.get("path", "")) != expected_relative or
                                done.get("prepared") != prepared_setup_proof(item, cache_record) or
                                not isinstance(done.get("inventories"), dict) or
                                not isinstance(done.get("vcs"), list)):
                            continue
                        old_archive = safe(old / expected_relative, immutable=True)
                        if (old_archive.stat().st_size != cache_record.get("size") or
                                digest(old_archive) != cache_record.get("sha256")):
                            continue
                        ensure_cache_wheels(cache_record, old)
                        old_downloads = safe(old / "audit/recipe-downloads" / (variant_key + ".json"), immutable=True)
                        if not isinstance(json.loads(old_downloads.read_bytes()), dict):
                            continue
                    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                        continue
                    archive = staged / expected_relative
                    if archive.exists():
                        if (archive.is_symlink() or not archive.is_file() or
                                archive.stat().st_size != cache_record["size"] or
                                digest(archive) != cache_record["sha256"]):
                            raise RuntimeError("current setup-cache artifact conflicts with a verified historical checkpoint; preserved")
                    else:
                        os.link(old_archive, archive)
                    downloads = variant_downloads / (variant_key + ".json")
                    if downloads.exists():
                        if downloads.is_symlink() or digest(downloads) != digest(old_downloads):
                            raise RuntimeError("current setup-cache provenance conflicts with a verified historical checkpoint; preserved")
                    else:
                        os.link(old_downloads, downloads)
                    write_checkpoint(ckpt_name, done)
                    print("reused verified task from compatible historical stage: " + logical, flush=True)
                    return True
                return False


            def stage_pinned_vcs(logical, incoming):
                """Only this task's pinned public mirrors enter its scratch VM."""
                plans = pool_record.get('task_plan') or {}
                plan = plans.get(logical)
                if not isinstance(plan, dict):
                    raise RuntimeError('dependency pool lacks a task plan: '+logical)
                refs = sorted(set(plan.get('vcs', []) + plan.get('optional_vcs', [])))
                frozen_file = dependency_pool / 'metadata' / 'vcs-frozen.json'
                frozen = json.loads(frozen_file.read_bytes())
                index = []
                for ref in refs:
                    commit = frozen.get(ref)
                    if commit is None:
                        if ref in plan.get('optional_vcs', []):
                            continue
                        raise RuntimeError('unfrozen required task VCS '+str(ref))
                    raw = ref.removeprefix('git+').split('#', 1)[0]
                    parsed = urlparse(raw)
                    candidate = parsed.path.lstrip('/')
                    revision = None
                    if '@' in candidate:
                        candidate, revision = candidate.rsplit('@', 1)
                    candidate = candidate.removesuffix('.git')
                    if (parsed.scheme != 'https' or parsed.hostname != 'github.com'
                            or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', candidate)
                            or not re.fullmatch(r'[a-f0-9]{40}', commit)):
                        raise RuntimeError('invalid frozen VCS in pool')
                    base_url = 'https://github.com/' + candidate + '.git'
                    mirror = dependency_pool / 'git-extra' / (candidate.replace('/', '_') + '.git')
                    if not mirror.is_dir() or mirror.is_symlink():
                        raise RuntimeError('missing pinned VCS mirror '+candidate)
                    key = hashlib.sha256((base_url + '@' + commit).encode()).hexdigest()
                    target = incoming / 'vcs' / (key + '.git')
                    target.parent.mkdir(exist_ok=True)
                    if not target.exists():
                        copy_git_mirror(mirror, target)
                    cmd('git', '--git-dir', str(target), 'cat-file', '-e', commit + '^{commit}')
                    cmd('git', '--git-dir', str(target), 'update-ref', 'refs/heads/frozen', commit)
                    cmd('git', '--git-dir', str(target), 'symbolic-ref', 'HEAD', 'refs/heads/frozen')
                    if revision and not re.fullmatch(r'[a-f0-9]{7,40}', revision):
                        result = subprocess.run(['git','check-ref-format','refs/heads/'+revision],
                                                capture_output=True, timeout=_versioned_host_subprocess_timeout())
                        if result.returncode:
                            raise RuntimeError('unsafe frozen VCS branch name')
                        cmd('git', '--git-dir', str(target), 'update-ref',
                            'refs/heads/' + revision, commit)
                    index.append({'url':base_url,'commit':commit,'archive':target.name})
                (incoming / 'vcs-index.json').write_text(json.dumps(index, sort_keys=True))

            from gpt_trace_transport.local_templates import canonical
            prepared_proofs, vcs_provenance, task_inventories = {}, {}, {}
            recipe_proofs = {task: {} for task in inputs["tasks"]}
            if set(recipe_options) != set(recipe_proofs) or any(not rows for rows in recipe_options.values()):
                raise RuntimeError("exploration wheelhouses differ from the pinned task contract")
            witnesses = {task: next(iter(rows)) for task, rows in recipe_options.items()}

            def record_recipe(logical, scope, done, downloads):
                receipt = {field: done[field] for field in ("cache_record", "vcs", "inventories", "prepared")}
                recipe_proofs[logical][scope] = {**receipt, "downloads": downloads.relative_to(staged).as_posix()}
                if witnesses[logical] == scope:
                    key = mapping[logical]["setup_cache"]
                    artifacts[key] = done["cache_record"]
                    vcs_provenance[logical] = done["vcs"]
                    task_inventories[logical] = done["inventories"]
                    prepared_proofs[logical] = done["prepared"]
                    alias = audit / (key + ".downloads.json")
                    if not (alias.exists() or alias.is_symlink()) or not safe(alias, immutable=True).samefile(downloads):
                        temporary = alias.with_name('.' + alias.name + '-' + uuid.uuid4().hex)
                        os.link(downloads, temporary)
                        os.replace(temporary, alias)
                        from gpt_trace_transport.local_templates import sync_directory
                        sync_directory(audit)

            blocked = job.get("exploration_observations", {})
            native_demands = {}
            for requirements in blocked.values():
                for key, paths in requirements.items():
                    if key in native_demands and native_demands[key] != paths:
                        raise RuntimeError("conflicting persisted native observations")
                    native_demands[key] = paths
            incoming = scratch_root / "swe-gym-task"
            scratch_tasks_root = scratch_root / "tasks"
            scratch_tasks_root.mkdir(mode=0o700, exist_ok=True)
            task_order = sorted(inputs["tasks"].items(), key=lambda row: (row[1]["repo"], row[1]["env_hash"], row[0]))
            work = ((logical, item, scope, files) for logical, item in task_order
                    for scope, files in recipe_options[logical].items())
            recipe_count = sum(len(rows) for rows in recipe_options.values())
            largest_task, largest_options = max(recipe_options.items(), key=lambda row: (len(row[1]), row[0]))
            print(f"recipe exploration: tasks={len(recipe_options)} scopes={recipe_count} "
                  f"largest_task={largest_task} largest_scope_count={len(largest_options)}", flush=True)
            cache_volumes = set()
            for task_index, (logical, item, scope, files) in enumerate(work):
                if hashlib.sha256(canonical(files) + b"\n").hexdigest() != scope:
                    raise RuntimeError("exploration wheelhouse identity differs")
                variant_key = mapping[logical]["setup_cache"] + "-" + scope
                if variant_key in blocked:
                    continue
                report("Préparation des recettes", task_index, recipe_count, "recettes", logical)
                free_space(staged, margin)
                task_scratch = scratch_tasks_root / ("task-" + quote(logical, safe="-_.")) / scope
                warm_path = task_scratch / "warm.qcow2"
                workspace = Workspace(BASE.parent, warm_path.with_name('warm.active.qcow2'),
                                      {'task': logical, 'scope': scope})
                active_backing = None
                if task_scratch.exists():
                    active_backing = workspace.active_backing(validate_image=validate_workspace_image)
                    for journal in task_scratch.glob('*.qcow2.lease.json'):
                        image = journal.with_name(journal.name.removesuffix('.lease.json'))
                        if image == workspace.image:
                            continue
                        # The journal binds its own image and the exact scope.
                        if image.name != warm_path.name and not re.fullmatch(
                                re.escape(warm_path.stem) + r'\.retry-[1-9][0-9]*' + re.escape(warm_path.suffix), image.name):
                            raise RuntimeError('unclassified task workspace lease: ' + str(journal))
                        Workspace(BASE.parent, image, {'task': logical, 'scope': scope}).reconcile(
                            validate_image=validate_workspace_image)
                active_item = None
                active_task_entries = set()
                active_compatible = False
                if active_backing is not None:
                    # Distinguish an interrupted allocation with no task payload
                    # from a present but unreadable/invalid task identity.
                    task_directory = '/opt/swe-gym-task'
                    if 'swe-gym-task' in capture('virt-ls', '-a', str(workspace.image), '/opt').decode().splitlines():
                        active_task_entries = set(capture('virt-ls', '-a', str(workspace.image), task_directory).decode().splitlines())
                        if 'item.json' in active_task_entries:
                            active_item = guest_json(workspace.image, task_directory + '/item.json')
                            if not isinstance(active_item, dict):
                                raise RuntimeError('invalid workspace task identity; retained: ' + str(workspace.image))
                    if active_item is not None and active_item != item:
                        raise RuntimeError('existing workspace task identity differs; retained: ' + str(workspace.image))
                    active_compatible = task_workspace_common_compatible(
                        active_backing, common, historical_stages, identity, item, os_manifest,
                        common_cache, environments[item['env_hash']], base=BASE,
                        image_info=lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))),
                        completion_matches=completion_matches, guest_json=guest_json, native=native_tools)
                    if active_backing != common:
                        print('historical task workspace parent: ' + str(active_backing) +
                              '; current=' + str(common) + '; compatible=' + str(active_compatible), flush=True)

                def matches_task_scratch(image):
                    if image == workspace.image:
                        return active_compatible and active_item == item
                    return (scratch_uses_common(image) and
                            guest_json_optional(image, "/opt/swe-gym-task/item.json") == item)

                def retire_unselected_workspace(reason):
                    # No rebasing and no destruction of unknown resources. The
                    # original lease authorizes this exact private image only.
                    if active_backing is None or not workspace.image.exists():
                        return
                    if Path(TASK_COMPLETION).name in active_task_entries or 'cache-proof.json' in active_task_entries:
                        raise RuntimeError('unexported completed workspace requires its own historical proof; retained: '
                                           + str(workspace.image))
                    evidence = task_scratch / ('retained-' + uuid.uuid4().hex)
                    exported = preserve_rejected_workspace(workspace.image, logical, scope, evidence)
                    proof = exported.with_name('disposition.json')
                    atomic_json(proof, {'schema': 1, 'reason': reason, 'task': logical, 'scope': scope,
                        'original_backing': str(active_backing), 'current_backing': str(common),
                        'current_pool_inputs_sha256': identity['pool_inputs_sha256'],
                        'evidence': exported.name, 'evidence_sha256': digest(exported)})
                    workspace.retire(proof, validate_image=validate_workspace_image)

                source_record = artifacts[mapping[logical]["task_source"]]
                ckpt_name = "task-v" + str(TASK_RUNTIME_SCHEMA) + "-" + variant_key + ".json"
                downloads = variant_downloads / (variant_key + ".json")
                recover_historical_task(logical, item, source_record, ckpt_name, variant_key, scope)
                done = read_checkpoint(ckpt_name)
                if done is not None:
                    cache_record = done["cache_record"]
                    archive = staged / cache_record["path"]
                    if (done.get("logical_task_id") != logical or done.get("scope") != scope or
                            done.get("task_runtime_schema") != TASK_RUNTIME_SCHEMA or
                            cache_record["kind"] != "setup_cache" or
                            cache_record["source_identity"] != source_record["source_identity"] or
                            archive.is_symlink() or not archive.is_file() or
                            digest(archive) != cache_record["sha256"] or
                            archive.stat().st_size != cache_record["size"] or
                            done.get("prepared") != prepared_setup_proof(item, cache_record)):
                        raise RuntimeError("verified task checkpoint changed; refusing unsafe reuse")
                    ensure_cache_wheels(cache_record, staged)
                    record_recipe(logical, scope, done, safe(downloads, immutable=True))
                    warm_completion = task_boot(item, source_record, scope, mode="warm")[1]
                    for candidate in task_scratch_attempts(warm_path):
                        if not candidate.exists():
                            continue
                        if (matches_task_scratch(candidate)
                                and completion_matches(candidate, TASK_COMPLETION, warm_completion)):
                            proof = guest_json(candidate, "/opt/swe-gym-task/cache-proof.json")
                            if (proof['sha256'] != cache_record['sha256'] or proof['size'] != cache_record['size']
                                    or checked_wheel_files(proof['wheel_files']) != checked_wheel_files(cache_record['wheel_files'])
                                    or proof['files'] != json.loads(safe(downloads, immutable=True).read_bytes())):
                                continue
                            owned = Workspace(BASE.parent, candidate, {'task': logical, 'scope': scope})
                            backing = active_backing if candidate == workspace.image else common
                            if owned.adopt_completed(backing, validate_image=validate_workspace_image):
                                owned.retire(checkpoints / ckpt_name, validate_image=validate_workspace_image)
                    retire_unselected_workspace('verified recipe checkpoint already published')
                    print("reused verified recipe: " + logical, flush=True)
                    continue

                task_scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
                safe(task_scratch, directory=True)
                warm_boot, warm_completion = task_boot(item, source_record, scope, mode="warm")
                warm, warm_ready = select_task_scratch(
                    warm_path,
                    matches=matches_task_scratch,
                    completed=lambda image: completion_matches(image, TASK_COMPLETION, warm_completion))
                warm_serial = audit / ("task-" + variant_key + ".warm.serial.log")
                try:
                    if warm_ready:
                        print("reused completed task warm scratch: " + logical, flush=True)
                    elif warm is not None:
                        recovery_boot, _ = task_boot(item, source_record, scope, mode="warm-recover")
                        print("recovering completed work from interrupted task warm scratch: " + logical, flush=True)
                        provision(warm, recovery_boot, serial_log=warm_serial.with_name(warm_serial.stem + '-recovery-' + uuid.uuid4().hex + '.log'), refresh_runtime=True)
                        recovery = guest_json_optional(warm, "/opt/swe-gym-task/recovery.json")
                        warm_ready = (recovery == {"reusable": True} and
                                      completion_matches(warm, TASK_COMPLETION, warm_completion))
                    if not warm_ready:
                        if warm != workspace.image:
                            retire_unselected_workspace('historical common is incompatible with current recipe inputs'
                                if not active_compatible else 'workspace has no reusable task state')
                        if warm == workspace.image:
                            if recovery != {"reusable": False}:
                                raise RuntimeError('workspace recovery outcome is indeterminate')
                            retire_unselected_workspace('verified warm recovery rejected incomplete task state')
                        _discard(incoming)
                        incoming.mkdir(mode=0o700)
                        (incoming / "item.json").write_text(json.dumps(item))
                        os.link(staged / source_record["path"], incoming / "source.tar.gz")
                        stage_pinned_vcs(logical, incoming)
                        wheelhouse = incoming / "pip-index"
                        wheelhouse.mkdir()
                        injected = {}
                        for filename, sha in files.items():
                            if not filename or filename != Path(filename).name or filename in (".", ".."):
                                raise RuntimeError("invalid scoped Pip archive filename")
                            archive = safe(recipe_archives[sha], immutable=True)
                            os.link(archive, wheelhouse / filename)
                            injected[filename] = {"sha256": sha, "size": archive.stat().st_size}
                        atomic_json(incoming / "pip-inputs.json", injected)
                        warm_cache = ensure_warm_cache_volume(variant_key)
                        cache_volumes.add(warm_cache)
                        warm = reset_scratch_overlay(workspace, common)
                        warm_serial = warm_serial.with_name(warm_serial.stem + '-' + uuid.uuid4().hex + '.log')
                        provision(warm, warm_boot, incoming,
                                  completion=(TASK_COMPLETION, warm_completion),
                                  cache_disk=warm_cache, serial_log=warm_serial, refresh_runtime=True)
                except NativeResolutionRequired as demand:
                    requested = native_tools.native_requirement_paths(demand.requirements)
                    observe_native(variant_key, requested)
                    for key, paths in requested.items():
                        if key in native_demands and native_demands[key] != paths:
                            raise RuntimeError("conflicting target native observations") from demand
                        native_demands[key] = paths
                    continue
                proof = guest_json(warm, "/opt/swe-gym-task/cache-proof.json")
                wheels = import_wheel_cas(warm, logical, proof)
                archive = cache_folder / (variant_key + ".tar.gz")
                if not (archive.is_file() and not archive.is_symlink() and
                        archive.stat().st_size == proof.get("size") and digest(archive) == proof.get("sha256")):
                    if archive.exists() or archive.is_symlink():
                        _discard(archive)
                    exported = cache_folder / (".export-" + variant_key)
                    if exported.exists():
                        shutil.rmtree(exported)
                    exported.mkdir()
                    cmd("virt-copy-out", "-a", str(warm), "/opt/swe-gym-task/setup-cache.tar.gz", str(exported))
                    (exported / "setup-cache.tar.gz").rename(archive)
                    exported.rmdir()
                if digest(archive) != proof["sha256"] or archive.stat().st_size != proof["size"]:
                    raise RuntimeError("task setup cache changed during export")
                cache_record = {"kind": "setup_cache", "logical_task_id": logical, "allowed_template_id": item["template_id"],
                                "source_identity": source_record["source_identity"], "sha256": proof["sha256"], "size": proof["size"],
                                "path": archive.relative_to(staged).as_posix(), "cache_format": 2, "wheel_files": wheels}
                atomic_json(downloads, proof["files"])
                vcs = guest_json(warm, "/opt/swe-gym-lite/task-provenance/" + logical + ".vcs.json")
                inventories = {
                    "repo_setup": guest_json(warm, "/opt/swe-gym-lite/task-provenance/" + logical + ".setup.json"),
                    "eval_setup": guest_json(warm, "/opt/swe-gym-lite/task-provenance/" + logical + ".json")}
                archive.chmod(0o444)
                durable_file(archive)
                done = {"logical_task_id": logical, "scope": scope, "task_runtime_schema": TASK_RUNTIME_SCHEMA,
                        "cache_record": cache_record, "vcs": vcs, "inventories": inventories,
                        "prepared": prepared_setup_proof(item, cache_record)}
                write_checkpoint(ckpt_name, done)
                record_recipe(logical, scope, done, downloads)
                if warm_serial.is_file():
                    durable_file(warm_serial)
                completed_workspace = workspace if warm == workspace.image else Workspace(
                    BASE.parent, warm, {'task': logical, 'scope': scope})
                backing = (active_backing if warm == workspace.image and active_backing is not None
                           and warm_ready else common)
                if completed_workspace.adopt_completed(backing, validate_image=validate_workspace_image):
                    completed_workspace.retire(checkpoints / ckpt_name, validate_image=validate_workspace_image)
                retire_unselected_workspace('verified recipe checkpoint already published')
                _discard(incoming)
            print(f"recipe cache volumes used={len(cache_volumes)} "
                  f"physical_bytes={physical_bytes(cache_volumes)}", flush=True)
            if native_demands:
                raise NativeResolutionRequired(native_demands)
            if any(proofs.keys() != recipe_options[logical].keys() for logical, proofs in recipe_proofs.items()):
                raise RuntimeError("scoped recipe proof coverage differs")
            report("Préparation des recettes", recipe_count, recipe_count, "recettes")
            atomic_json(audit / "recipe-proofs.json", recipe_proofs)
            atomic_json(audit / "task-inventories.json", task_inventories)
            atomic_json(audit / "vcs-provenance.json", vcs_provenance)
            atomic_json(audit / "prepared-setups.json", prepared_proofs)

            repos = staged / "repos"
            repos.mkdir(exist_ok=True)
            templates, isolations = {}, {"common": common_validation}
            base_record = {"path": str(BASE), "sha256": digest(BASE)}
            common_layers = _common_chain(common, BASE,
                lambda path: json.loads(capture('qemu-img', 'info', '--output=json', str(path))))
            common_records = [{"path": path.relative_to(staged).as_posix(), "sha256": digest(path)}
                              for path in common_layers[:-1]]
            for repo_index, repo in enumerate(repos_set):
                report("Templates des dépôts", repo_index, len(repos_set), "dépôts", repo)
                image = repos / (repo.replace("/", "_") + ".qcow2")
                repo_completion = {"schema": 1, "kind": "repository", "repo": repo,
                    "template_abi": job["compatibility"]["template_abi"],
                    "source_fingerprint": inputs["source_fingerprint"]}
                ready = False
                if image.exists():
                    if image.is_symlink() or not image.is_file():
                        raise RuntimeError("unsafe persistent repository image; preserved")
                    info = json.loads(capture("qemu-img", "info", "--output=json", str(image)))
                    backing_name = info.get("full-backing-filename") or info.get("backing-filename")
                    backing_path = Path(backing_name) if backing_name and Path(backing_name).is_absolute() else image.parent / str(backing_name)
                    if info.get("format") != "qcow2" or not backing_name or backing_path.resolve() != common.resolve():
                        raise RuntimeError("existing repository volume has another backing; preserved; use make throw_volumes")
                    legacy_repo_complete = False
                    if generic_guest_complete(image):
                        try:
                            legacy_repo_complete = (
                                guest_json(image, "/opt/swe-gym-lite/repo.json") ==
                                    {"repo": repo, "template_id": "swe-gym-lite/" + repo.replace("/", "_")}
                                and guest_json(image, "/opt/swe-gym-lite/isolation-validation.json") == common_validation)
                        except (OSError, ValueError, subprocess.SubprocessError):
                            legacy_repo_complete = False
                    ready = completion_matches(image, REPO_COMPLETION, repo_completion) or legacy_repo_complete
                if ready:
                    refresh_overlay_runtime(image)
                    subprocess.run(["qemu-img", "check", str(image)], check=True, timeout=_versioned_host_subprocess_timeout())
                    print("reused verified repository image " + repo, flush=True)
                else:
                    if not image.exists():
                        overlay(image, common)
                    boot = "/usr/bin/python3 - <<'PY_GUEST'\nimport runpy,json\nmodule=runpy.run_path('/opt/swe-gym-lite/runtime.py')\n"
                    boot += "module['build_repo']({}," + repr(repo) + ")\n"
                    boot += "json.dump(module['validate_isolation'](),open('/opt/swe-gym-lite/isolation-validation.json','w'))\n"
                    boot += "json.dump(" + repr(repo_completion) + ",open('" + REPO_COMPLETION + "','w'),sort_keys=True)\nPY_GUEST\n"
                    provision(image, boot, completion=(REPO_COMPLETION, repo_completion),
                              refresh_runtime=True)
                image.chmod(0o444)
                isolations[repo] = guest_json(image, "/opt/swe-gym-lite/isolation-validation.json")
                if isolations[repo] != common_validation:
                    raise RuntimeError("repository template leaked source or mirror state")
                templates["swe-gym-lite/" + repo.replace("/", "_")] = {"chain": [
                    {"path": image.relative_to(staged).as_posix(), "sha256": digest(image)}, *common_records, base_record]}
            report("Templates des dépôts", len(repos_set), len(repos_set), "dépôts")
            report("Validation des templates")
            sizes = {}
            for image in [common, *sorted(repos.glob("*.qcow2"))]:
                chain = json.loads(capture("qemu-img", "info", "--backing-chain", "--output=json", str(image)))
                expected = common_layers if image == common else [image, *common_layers]
                if len(chain) != len(expected) or any(row.get("format") != "qcow2" or Path(row["filename"]).resolve() != path.resolve()
                                                      for row, path in zip(chain, expected, strict=True)):
                    raise RuntimeError("QCOW2 backing chain failed validation")
                cmd("qemu-img", "check", str(image))
                sizes[image.relative_to(staged).as_posix()] = {"virtual_bytes": chain[0]["virtual-size"], "physical_bytes": image.stat().st_blocks * 512}
            for logical, item in inputs["tasks"].items():
                record = artifacts[mapping[logical]["task_source"]]
                tools.validate_artifact(item, staged / record["path"], record)
            expected_tasks = len(inputs["tasks"]); expected_repos = len(repos_set); expected_envs = len(inputs["environments"])
            if len(mapping) != expected_tasks or len(templates) != expected_repos or len(environments) != expected_envs or len(prepared_proofs) != expected_tasks:
                raise RuntimeError("final task/template/environment/setup-cache coverage changed")

            referenced_wheels = {}
            wheel_reference_bytes = 0
            for record in artifacts.values():
                if record.get("kind") != "setup_cache" or record.get("cache_format", 1) != 2:
                    continue
                for wheel in checked_wheel_files(record.get("wheel_files")).values():
                    sha, size = wheel["sha256"], wheel["size"]
                    previous = referenced_wheels.setdefault(sha, size)
                    if previous != size:
                        raise RuntimeError("wheel SHA-256 size collision")
                    wheel_reference_bytes += size
            for proofs in recipe_proofs.values():
                for receipt in proofs.values():
                    for wheel in checked_wheel_files(receipt["cache_record"]["wheel_files"]).values():
                        previous = referenced_wheels.setdefault(wheel["sha256"], wheel["size"])
                        if previous != wheel["size"]:
                            raise RuntimeError("wheel SHA-256 size collision across recipe proofs")
            for path in list(wheel_cas.iterdir()):
                if path.is_symlink() or not path.is_file() or re.fullmatch(r"[0-9a-f]{64}", path.name) is None:
                    raise RuntimeError("unexpected wheel CAS entry")
                if path.name not in referenced_wheels:
                    path.unlink()
            wheel_cas_manifest = {}
            for sha, size in sorted(referenced_wheels.items()):
                path = wheel_cas / sha
                if not verify_wheel_object(path, sha, size):
                    raise RuntimeError("final wheel CAS object differs")
                path.chmod(0o444)
                wheel_cas_manifest[sha] = {"path": path.relative_to(staged).as_posix(),
                                           "sha256": sha, "size": size}

            from workstation_broker.templates import SECURITY_CONTRACT, TemplateRegistry
            resolved = {"schema_version": 2, "recipe_version": 2,
                "template_abi": job["compatibility"]["template_abi"],
                "task_runtime_schema": TASK_RUNTIME_SCHEMA, "pins": pins,
                "source_fingerprint": inputs["source_fingerprint"], "security": SECURITY_CONTRACT,
                "golden": {"sha256": base_record["sha256"], "provenance": json.loads(BASE.with_suffix('.provenance.json').read_text())},
                "builder_sources": {path.relative_to(ROOT).as_posix(): digest(path) for path in
                    [Path(__file__), GUEST, GUEST.with_name('task_sources.py'), GUEST.with_name('os_packages.py')]},
                "host_git_version": capture('git','--version').decode().strip(),
                "miniconda": {"installer": MINICONDA, "sha256": MINICONDA_SHA256},
                "capacity": {"virtual_gib": args.virtual_gib, "free_space_gib": args.free_space_gib},
                "resolved_os": os_manifest, "environments": environments,
                "dependency_pool": {"inventory_sha256": publication["manifest_sha256"],
                                     "operation_id": pool_record.get("operation_id"),
                                     "objects": len(pool_record.get("objects", {}))},
                "recipe_proofs_sha256": digest(audit / 'recipe-proofs.json'),
                "environment_downloads_sha256": digest(audit / 'environment-downloads.json'),
                "task_inventories_sha256": digest(audit / 'task-inventories.json'),
                "vcs_provenance_sha256": digest(audit / 'vcs-provenance.json'),
                "cache_provenance": {path.name: digest(path) for path in sorted(audit.glob('*.downloads.json'))},
                "artifacts": artifacts, "task_artifacts": mapping, "wheel_cas": wheel_cas_manifest,
                "templates": templates, "isolation_validation": isolations,
                "prepared_setups_sha256": digest(audit / 'prepared-setups.json')}
            # All resolved input bytes AND final QCOW2 hashes are now known. Disk
            # backings are relative, so the final directory name is not an input.
            generation = generation_identity(resolved)
            atomic_json(staged / "resolved-inputs.json", resolved)
            shutil.rmtree(inputs_root)
            (staged / 'firstboot.sh').unlink(missing_ok=True)
            # Keep verified checkpoints; normal commands never erase persistent template progress.
            summary = {"common_physical_bytes": physical_bytes(common_layers[:-1]),
                       "repo_templates_physical_bytes": physical_bytes(repos.glob('*.qcow2')),
                       "task_sources_physical_bytes": physical_bytes(source_folder.glob('*.tar.gz')),
                       "task_sources_logical_bytes": sum(p.stat().st_size for p in source_folder.glob('*.tar.gz')),
                       "setup_caches_physical_bytes": physical_bytes(cache_folder.glob('*.tar.gz')),
                       "setup_caches_logical_bytes": sum(p.stat().st_size for p in cache_folder.glob('*.tar.gz')),
                       "wheel_cas_physical_bytes": physical_bytes(wheel_cas.glob('*')),
                       "wheel_cas_unique_logical_bytes": sum(referenced_wheels.values()),
                       "wheel_references_logical_bytes": wheel_reference_bytes}
            manifest = {"schema_version": 2, "recipe_version": 2, "template_abi": job["compatibility"]["template_abi"],
                "task_runtime_schema": TASK_RUNTIME_SCHEMA,
                "generation": generation, "source_fingerprint": inputs["source_fingerprint"],
                "pins": pins, "security": SECURITY_CONTRACT,
                "resolved_inputs_sha256": digest(staged / 'resolved-inputs.json'),
                "invariants": {"tasks": len(inputs["tasks"]), "repos": len(repos_set), "env_hashes": len(inputs["environments"]), "unmapped_tasks": 0, "missing_base_commits": 0},
                "env_mapping": {key: value['stored_name'] for key, value in inputs['environments'].items()},
                "templates": templates, "artifacts": artifacts, "task_artifacts": mapping,
                "dependency_pool": resolved["dependency_pool"],
                "wheel_cas": wheel_cas_manifest, "sizes": sizes,
                "isolation_validation": isolations, "allocation": summary}

            from gpt_trace_transport.local_templates import compatibility, seal_validation
            atomic_json(staged / "manifest.json", manifest)
            seal_validation(staged, compatibility(BASE, ROOT))

            checked_images = {}
            def image_info(path):
                from gpt_trace_transport.local_templates import file_signature
                value = json.loads(capture("qemu-img", "info", "--output=json", str(path)))
                signature = file_signature(path)
                if checked_images.get(path) != signature:
                    command("qemu-img", "check", str(path), timeout=_versioned_host_subprocess_timeout())
                    checked_images[path] = signature
                return value

            def registry_factory(root, base):
                return TemplateRegistry(root, base, image_info, source_root=ROOT)

            def validate(final, selected_generation):
                registry = registry_factory(TEMPLATES, BASE)
                registry.validate_generation(selected_generation, complete=True, check_images=True)
                for template_id in templates:
                    record = registry.select(template_id, selected_generation)
                    for logical, row in mapping.items():
                        if row["template_id"] == template_id:
                            registry.task_scope(record, logical)
                if generation_identity(json.loads((final / "resolved-inputs.json").read_text())) != selected_generation:
                    raise RuntimeError("local resolved-input identity mismatch")
            final = install_generation(staged, target_root, manifest, validate)
            summary['total_immutable_generation_physical_bytes'] = physical_bytes([final, *final.rglob('*')])
            print(json.dumps({"generation": generation, "invariants": manifest['invariants'], "allocation": summary}, indent=2))
            return final
        except BaseException as exc:
            # No normal failure is authorized to erase template volumes/checkpoints.
            # Preserve the single stable stage so a later explicit fetch continues
            # after a code/network/operator fix.  Only make throw_volumes can wipe it.
            print("build stopped; persistent resumable state retained: " + str(staged), file=sys.stderr)
            if isinstance(exc, (RecoverableBuildError, NativeResolutionRequired)):
                raise
            raise RecoverableBuildError(str(exc)) from exc


def main():
    raise SystemExit("Use make superbench-fetch ADAPTER=swe-gym-lite on the control host; this local builder is an internal worker recipe")


if __name__ == "__main__":
    main()

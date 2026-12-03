#!/usr/bin/env python3
# GPT_TRACE_SWEGYM_CONDA_LOCK_V1
"""Maintenance-only compiler for the SWE-Gym Lite Conda archive lock.

It does not execute benchmark task recipes. It pulls one published evaluation
image per environment hash and reads Conda provenance (`conda-meta/history`,
final `conda-meta/*.json`, and cached `repodata_record.json`). The resulting
lock is checked against the target userland before publication. It contains exact
package URLs and SHA-256 digests and is consumed by the
host-only dependency fetcher without running a Conda solver.
"""
from __future__ import annotations

def _versioned_host_subprocess_timeout():
    import tomllib
    from pathlib import Path
    policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned host subprocess deadline')
    with policy.open('rb') as stream:
        value = tomllib.load(stream)['acquisition']['timeout_seconds']
    if type(value) is not int or value < 1:
        raise RuntimeError('invalid versioned host subprocess deadline')
    return value



import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tarfile
import tomllib
import urllib.parse
import urllib.request
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}\Z")
ALLOWED_HOSTS = frozenset({"conda.anaconda.org", "repo.anaconda.com"})
ADAPTER = Path("apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym")


def pinned_target():
    pins=json.loads((ADAPTER / "pins.json").read_bytes())
    image_prefix=pins.get("evaluation_image_prefix")
    platform=pins.get("conda_platform")
    if (not isinstance(image_prefix,str) or not image_prefix
            or not isinstance(platform,str) or not platform):
        raise RuntimeError("pinned evaluation target identity is missing")
    return image_prefix,platform


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode()).hexdigest()


def python_version(script):
    values = re.findall(
        r"(?<![A-Za-z0-9_.-])python\s*=\s*(\d+\.\d+)(?:\.\*)?(?![A-Za-z0-9_.-])",
        "\n".join(script))
    if not values:
        raise RuntimeError("Conda environment has no Python constraint")
    return values[-1]


def contract_python_minors():
    contract = json.loads((ADAPTER / "contract.json").read_bytes())
    values = sorted({python_version(row["original_script"])
                     for row in contract.get("environments", {}).values()})
    if not values:
        raise RuntimeError("SWE-Gym contract has no Python identities")
    return tuple(values)


PYTHONS = contract_python_minors()


def shell_segments(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    lexer.commenters = ""
    tokens = list(lexer)
    segments = []
    current = []
    for token in tokens:
        if token in (";", "&&", "||", "|"):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def post_install_specs(script):
    result = []
    for command in script:
        try:
            segments = shell_segments(command)
        except ValueError:
            continue
        for tokens in segments:
            for pos, token in enumerate(tokens):
                if Path(token).name != "conda" or pos + 1 >= len(tokens) or tokens[pos + 1] != "install":
                    continue
                specs = []
                i = pos + 2
                while i < len(tokens):
                    token = tokens[i]
                    if token in ("-n", "--name", "-p", "--prefix"):
                        i += 2
                        continue
                    if token in ("-y", "--yes", "-q", "--quiet"):
                        i += 1
                        continue
                    if token.startswith("-"):
                        raise RuntimeError("unsupported post-create Conda option: " + token)
                    specs.append(token)
                    i += 1
                if specs:
                    result.append(specs)
    return result


def transaction_keys(env_hash, script):
    post = post_install_specs(script)
    if not post:
        return ["env-" + env_hash]
    result = ["env-" + env_hash + "-base"]
    for index in range(1, len(post) + 1):
        result.append("env-" + env_hash if index == len(post)
                      else "env-" + env_hash + "-step" + str(index))
    return result


def image_name(instance_id):
    if not isinstance(instance_id, str) or not instance_id or "\0" in instance_id:
        raise RuntimeError("invalid instance ID")
    image_prefix,_platform=pinned_target()
    return image_prefix + instance_id.replace("__", "_s_")


def docker_command():
    if shutil.which("docker"):
        probe = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=_versioned_host_subprocess_timeout())
        if probe.returncode == 0:
            return ["docker"]
    if shutil.which("sudo") and shutil.which("docker"):
        # sudo may use /dev/tty for an interactive password prompt. Do not use a
        # shell or copy caller credentials into the container.
        probe = subprocess.run(["sudo", "docker", "info"], stdout=subprocess.DEVNULL, timeout=_versioned_host_subprocess_timeout())
        if probe.returncode == 0:
            return ["sudo", "docker"]
    raise RuntimeError("Docker is required to compile conda-lock.json")


def command(docker, *args, capture=False, check=True, timeout=None):
    argv = [*docker, *map(str, args)]
    print("[conda-lock]", " ".join(argv), flush=True)
    return subprocess.run(argv, check=check, text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None, timeout=timeout)


EXTRACTOR = r"""import hashlib,json
from pathlib import Path

env=Path("/opt/miniconda3/envs/testbed/conda-meta")
cache=Path("/opt/miniconda3/pkgs")
if not (env/"history").is_file():
    raise SystemExit("missing testbed conda history")
history=(env/"history").read_text()
dists=sorted({line[1:].strip().split("::",1)[-1]
              for line in history.splitlines() if line[:1] in ("+","-")})
records={}
missing=[]
for dist in dists:
    path=cache/dist/"info"/"repodata_record.json"
    if not path.is_file():
        missing.append(dist); continue
    data=json.loads(path.read_text())
    if not data.get("sha256"):
        fn=data.get("fn")
        archive=cache/fn if isinstance(fn,str) else None
        if archive is not None and archive.is_file():
            h=hashlib.sha256()
            with archive.open("rb") as stream:
                for chunk in iter(lambda:stream.read(1048576),b""):h.update(chunk)
            data["sha256"]=h.hexdigest()
    records[dist]={key:data.get(key) for key in
        ("name","version","build","build_string","url","channel","subdir","fn","sha256","md5","size")}
final=[]
for path in sorted(env.glob("*.json")):
    data=json.loads(path.read_text())
    final.append({key:data.get(key) for key in
        ("name","version","build","build_string","url","channel","subdir","fn","sha256","md5","size")})
print(json.dumps({"history":history,"records":records,"missing":missing,"final":final},
                 sort_keys=True,separators=(",",":")))
"""


def validate_url(url):
    parsed = urllib.parse.urlsplit(str(url))
    if (parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS or
            parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise RuntimeError("untrusted Conda package URL: " + str(url))
    filename = Path(parsed.path).name
    if not (filename.endswith(".conda") or filename.endswith(".tar.bz2")):
        raise RuntimeError("unexpected Conda package filename: " + filename)
    return str(url)


def complete_record(raw):
    if not isinstance(raw, dict):
        raise RuntimeError("invalid Conda package record")
    name, version = raw.get("name"), raw.get("version")
    build = raw.get("build_string") or raw.get("build")
    fn = raw.get("fn")
    url = raw.get("url")
    if not url and isinstance(raw.get("channel"), str) and isinstance(fn, str):
        channel=raw["channel"].rstrip("/")
        subdir=raw.get("subdir")
        if isinstance(subdir,str) and Path(urllib.parse.urlsplit(channel).path).name!=subdir:
            channel += "/" + subdir
        url = channel + "/" + fn
    if not all(isinstance(value, str) and value for value in (name, version, build, url)):
        raise RuntimeError("incomplete Conda package identity")
    url = validate_url(url)
    sha = raw.get("sha256")
    if not isinstance(sha, str) or SHA.fullmatch(sha) is None:
        print("[conda-lock] SHA-256 absent from image metadata; hashing " + url, flush=True)
        request = urllib.request.Request(url, headers={"User-Agent":"gpt-trace-conda-lock/1"})
        h = hashlib.sha256()
        with urllib.request.urlopen(request, timeout=180) as response:
            if urllib.parse.urlsplit(response.url).scheme != "https":
                raise RuntimeError("untrusted Conda redirect")
            for chunk in iter(lambda: response.read(1048576), b""):
                h.update(chunk)
        sha = h.hexdigest()
    filename = Path(urllib.parse.urlsplit(url).path).name
    expected = f"{name}-{version}-{build}"
    if filename not in (expected + ".conda", expected + ".tar.bz2"):
        raise RuntimeError("Conda archive identity differs from package metadata: " + filename)
    subdir = raw.get("subdir")
    if subdir not in ("linux-64", "noarch"):
        raise RuntimeError("unsupported Conda subdir: " + str(subdir))
    return {"name":name,"version":version,"build":build,"url":url,
            "sha256":sha,"channel":raw.get("channel"),"subdir":subdir}


def dist_name(record):
    return f"{record['name']}-{record['version']}-{record['build']}"


def parse_history(history, records):
    blocks=[]
    current=[]
    for line in history.splitlines():
        if line.startswith("==>") and line.endswith("<=="):
            if current:
                blocks.append(current); current=[]
            continue
        if line[:1] not in ("+", "-"):
            continue
        dist=line[1:].strip().split("::",1)[-1]
        if dist not in records:
            raise RuntimeError("history references package without cache metadata: " + dist)
        current.append((line[0],dist))
    if current:
        blocks.append(current)
    state={}
    snapshots=[]
    for events in blocks:
        for operation,dist in events:
            record=records[dist]
            name=record["name"]
            if operation=="-":
                if state.get(name)!=dist:
                    raise RuntimeError("Conda history removal does not match current state: " + dist)
                del state[name]
            else:
                state[name]=dist
        snapshots.append(tuple(state[name] for name in sorted(state)))
    return snapshots


def image_digest(docker, image):
    result=command(docker,"image","inspect",image,capture=True,timeout=60)
    data=json.loads(result.stdout)
    if not isinstance(data,list) or len(data)!=1:
        raise RuntimeError("invalid Docker image inspection")
    digests=data[0].get("RepoDigests") or []
    values=[]
    for value in digests:
        if isinstance(value,str) and "@sha256:" in value:
            values.append(value.split("@",1)[1])
    values=sorted(set(values))
    if not values or any(re.fullmatch(r"sha256:[0-9a-f]{64}",x) is None for x in values):
        raise RuntimeError("pulled image has no immutable repository digest: " + image)
    # The content ID is what matters; multiple aliases to the same image are OK.
    if len(set(values))!=1:
        raise RuntimeError("image inspection returned conflicting content digests: " + image)
    return values[0]


def image_exists_locally(docker,image):
    return command(docker,"image","inspect",image,capture=True,check=False,timeout=30).returncode==0


def choose_image(docker, instance_ids):
    # The first published candidate is deterministic. A shared env may have many
    # task images; all must contain the same environment recipe hash.
    for instance_id in sorted(instance_ids):
        image=image_name(instance_id)
        probe=command(docker,"manifest","inspect",image,capture=True,check=False,timeout=120)
        if probe.returncode==0:
            return instance_id,image
    raise RuntimeError("no published SWE-Gym evaluation image for environment candidates")


def extract_image(docker,image):
    result=command(docker,"run","--rm","--network","none","--read-only",
        "-e","PYTHONDONTWRITEBYTECODE=1","--entrypoint","/opt/miniconda3/bin/python",
        image,"-c",EXTRACTOR,capture=True,timeout=300)
    try:
        data=json.loads(result.stdout)
    except Exception as exc:
        raise RuntimeError("image Conda metadata extractor returned invalid JSON") from exc
    if data.get("missing"):
        raise RuntimeError("image package cache lacks historical metadata: " + str(data["missing"][:10]))
    return data


def canonical_lock_bytes(lock):
    return (json.dumps(lock,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()


def validate_abi(root, lock, environments, args):
    """Use a disposable overlay of the stopped target, retaining all evidence."""
    from conda_abi_lock import archive_path
    catalogue = historical_artifacts(lock)
    image = args.validation_image.resolve(strict=True)
    if not image.is_file():
        raise RuntimeError("validation image must be a stopped QCOW2 target")
    config = tomllib.loads((root / 'config/preparation.toml').read_text())
    controls = config['build']
    deadline = _versioned_host_subprocess_timeout()
    validation_deadline = args.validation_timeout_seconds
    if type(validation_deadline) is not int or validation_deadline < 1:
        raise ValueError('ABI validation deadline must be positive')
    base = Path(tomllib.loads((root / 'config/distributed.toml').read_text())['paths']['base_image'])
    cas = base.parent / 'dependency-pool' / 'ready' / 'objects' / 'sha256'
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', str(image)], timeout=deadline))
    if info.get('format') != 'qcow2':
        raise RuntimeError('validation image is not QCOW2')
    work = Path(tempfile.mkdtemp(prefix='.conda-abi-validation-', dir=image.parent))
    overlay = work / 'validation.qcow2'
    print('[conda-lock] retained ABI validation workspace:', work, flush=True)
    subprocess.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(overlay)], check=True, timeout=deadline)
    guest_work = '/opt/' + work.name
    archive_root = Path('/opt/swe-gym-lock')
    def customize(*options, timeout=deadline):
        subprocess.run(['virt-customize', '--no-network', '--memsize', str(controls['memory_min_mb']),
                        '--smp', str(min(controls['vcpu_cap'], len(os.sched_getaffinity(0)))),
                        '-a', str(overlay), *map(str, options)], check=True, timeout=timeout)
    customize('--mkdir', guest_work, '--mkdir', archive_root)
    # The input image must already contain the target OS closure and the pinned
    # Miniconda installation. Missing archive bytes can be supplied from CAS or
    # acquired by their original URL; the offline worker verifies every digest.
    existing = set(subprocess.check_output(['virt-ls', '-a', str(overlay), str(archive_root)], text=True, timeout=deadline).splitlines())
    limit = controls['template_payload_batch_mib'] * 1024**2
    members = controls['template_payload_batch_members']
    if min(limit, members) < 1:
        raise RuntimeError('invalid configured payload batch limit')
    batch, size = [], 0
    def upload():
        nonlocal size
        if not batch:
            return
        with tempfile.TemporaryDirectory(dir=work, prefix='payload-') as folder:
            bundle = Path(folder) / 'archives.tar'
            with tarfile.open(bundle, 'w', dereference=True) as tar:
                for path, target in batch:
                    tar.add(path, arcname=str(target.relative_to('/opt')), recursive=False)
            subprocess.run(['virt-tar-in', '-a', str(overlay), str(bundle), '/opt'], check=True, timeout=deadline)
        batch.clear()
        size = 0
    with tempfile.TemporaryDirectory(dir=work, prefix='acquisition-') as directory:
        for sha, record in sorted(catalogue.items()):
            target = archive_path(archive_root, record)
            validate_url(record['url'])
            if sha in existing:
                continue
            path = cas / sha[:2] / sha
            if not path.exists():
                path = Path(directory) / sha
                with urllib.request.urlopen(record['url'], timeout=config['acquisition']['timeout_seconds']) as response, path.open('xb') as stream:
                    if urllib.parse.urlsplit(response.url).scheme != 'https':
                        raise RuntimeError('untrusted archive redirect')
                    shutil.copyfileobj(response, stream)
            if path.is_symlink() or not path.is_file() or digest(path) != sha:
                raise RuntimeError('archive bytes differ from historical lock: ' + sha)
            length = path.stat().st_size
            if batch and (size + length > limit or len(batch) >= members):
                upload()
            batch.append((path, target))
            size += length
        upload()
    runtime = root / ADAPTER / 'guest_runtime.py'
    os_packages = runtime.with_name('os_packages.py')
    worker = root / 'scripts/conda_abi_lock.py'
    request = {'lock': {**lock, 'artifacts': catalogue}, 'archives': str(archive_root), 'runtime': guest_work + '/runtime.py',
               'recipes': {key: row['original_script'] for key, row in environments.items()},
               'post_specs': {key: post_install_specs(row['original_script']) for key, row in environments.items()},
               'budget': args.max_abi_attempts,
               'bootstrap': config['bootstrap']['miniconda_archive']}
    request_path = work / 'request.json'
    request_path.write_bytes(canonical_lock_bytes(request))
    command_line = shlex.join(['/opt/miniconda3/bin/python', '-I', '-B', guest_work + '/worker.py',
                               guest_work + '/request.json', guest_work + '/result.json'])
    validation_command = 'set -o pipefail; env -u GPTTRACE_TEMPLATE_TRACE CONDA_OFFLINE=true ' + command_line + ' 2>&1 | tee ' + shlex.quote(guest_work + '/validation.log')
    customize('--upload', str(worker) + ':' + guest_work + '/worker.py',
              '--upload', str(runtime) + ':' + guest_work + '/runtime.py',
              '--upload', str(os_packages) + ':' + guest_work + '/os_packages.py',
              '--upload', str(request_path) + ':' + guest_work + '/request.json',
              '--run-command', shlex.join(['bash', '-c', validation_command]),
              timeout=validation_deadline)
    result = json.loads(subprocess.check_output(['virt-cat', '-a', str(overlay), guest_work + '/result.json'], timeout=deadline))
    (work / 'result.json').write_bytes(canonical_lock_bytes(result))
    expected_target = {'os_manifest_sha256': hashlib.sha256(subprocess.check_output(
        ['virt-cat', '-a', str(image), '/opt/swe-gym-lite/os-manifest.json'], timeout=deadline)).hexdigest(),
        'runtime_sha256': digest(runtime), 'os_packages_sha256': digest(os_packages), 'validator_sha256': digest(worker)}
    if result.get('target') != expected_target:
        raise RuntimeError('ABI validation target/source identity differs')
    return integrate_abi_result(lock, result)


def historical_artifacts(lock):
    artifacts = dict(lock['artifacts'])
    for sha, record in lock.get('abi_provenance', {}).get('unused_artifacts', {}).items():
        if sha in artifacts and artifacts[sha] != record:
            raise RuntimeError('conflicting historical archive metadata')
        artifacts[sha] = record
    return artifacts


def integrate_abi_result(lock, result):
    """Publish only a complete receipt for every original transaction."""
    if (result.get('schema') != 1 or not isinstance(result.get('conda_version'), str)
            or set(result.get('target', {})) != {'os_manifest_sha256', 'runtime_sha256', 'os_packages_sha256', 'validator_sha256'}
            or any(not SHA.fullmatch(str(value)) for value in result['target'].values())):
        raise RuntimeError('invalid Conda ABI validation receipt')
    receipts = result['transactions']
    expected = {tx['key'] for env in lock['environments'].values() for tx in env['transactions']}
    if set(receipts) != expected:
        raise RuntimeError('incomplete ABI validation coverage')
    import copy
    updated = copy.deepcopy(lock)
    original_artifacts = historical_artifacts(lock)
    source_transactions = lock.get('abi_provenance', {}).get('source_transactions',
        {key: row['transactions'] for key, row in lock['environments'].items()})
    validation = {}
    for key, environment in updated['environments'].items():
        previous = lock['environments'][key]['transactions']
        validated = []
        for tx in previous:
            proof = receipts[tx['key']]
            row = proof['validated']
            if proof['original'] != tx or set(row) != set(tx) or row['key'] != tx['key'] or row['python'] != tx['python']:
                raise RuntimeError('ABI validation transaction differs from original identity')
            packages = row['packages']
            if not packages or len(packages) != len(set(packages)) or any(sha not in original_artifacts for sha in packages):
                raise RuntimeError('ABI validation escaped historical archive universe')
            names = [original_artifacts[sha]['name'] for sha in packages]
            if len(names) != len(set(names)):
                raise RuntimeError('duplicate package in validated transaction')
            python, = [original_artifacts[sha]['version'] for sha in packages if original_artifacts[sha]['name'] == 'python']
            if '.'.join(python.split('.')[:2]) != row['python']:
                raise RuntimeError('validated Python minor differs')
            changed = set(packages) != set(tx['packages'])
            if changed and not proof['conflicts']:
                raise RuntimeError('unmotivated ABI change')
            if any(set(conflict['packages']) == set(packages) for conflict in proof['conflicts']):
                raise RuntimeError('ABI validation published a rejected combination')
            validated.append(row)
        environment['transactions'] = validated
        validation[key] = [{'key': tx['key'], 'original': tx['packages'],
            'validated': receipts[tx['key']]['validated']['packages'],
            'rejected': [{'packages': conflict['packages'], 'owners': conflict['owners']}
                         for conflict in receipts[tx['key']]['conflicts']]} for tx in previous]
    referenced = {sha for env in updated['environments'].values() for tx in env['transactions'] for sha in tx['packages']}
    updated['artifacts'] = {sha: original_artifacts[sha] for sha in sorted(referenced)}
    updated['abi_provenance'] = {'schema': 1, 'source_transactions': source_transactions,
        'unused_artifacts': {sha: record for sha, record in original_artifacts.items() if sha not in referenced},
        'conda_version': result['conda_version'], 'target': result['target'], 'validation': validation}
    return updated


def write_lock(lock_path, lock, previous_bytes):
    data = canonical_lock_bytes(lock)
    if (lock_path.read_bytes() if lock_path.exists() else None) != previous_bytes:
        raise RuntimeError('Conda lock changed during validation')
    fd, temporary = tempfile.mkstemp(prefix='.conda-lock.', dir=lock_path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, lock_path)
        directory = os.open(lock_path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)
    print('[conda-lock] wrote', lock_path, flush=True)
    print('[conda-lock] sha256', hashlib.sha256(data).hexdigest(), flush=True)


def main(argv=None):
    parser=argparse.ArgumentParser()
    parser.add_argument("--repo-root",type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument("--keep-images",action="store_true")
    parser.add_argument("--repair-existing", action="store_true")
    parser.add_argument("--validation-image", type=Path, required=True,
                        help="Stopped prepared target QCOW2 with pinned Miniconda and native OS closure")
    parser.add_argument("--max-abi-attempts", type=int, required=True,
                        help="Maximum solver branches per transaction")
    parser.add_argument("--validation-timeout-seconds", type=int, required=True,
                        help="Wall-clock limit for the explicit maintenance ABI validation operation")
    args=parser.parse_args(argv)
    if args.validation_timeout_seconds < 1:
        parser.error('--validation-timeout-seconds must be positive')
    root=args.repo_root.resolve()
    adapter=root/ADAPTER
    contract_path=adapter/"contract.json"
    pins_path=adapter/"pins.json"
    lock_path=adapter/"conda-lock.json"
    if args.max_abi_attempts < 1:
        parser.error('--max-abi-attempts must be positive')
    previous_bytes = lock_path.read_bytes() if lock_path.exists() else None
    contract=json.loads(contract_path.read_bytes())
    pins=json.loads(pins_path.read_bytes())
    contract_sha=digest(contract_path)
    if contract_sha!=pins.get("contract_sha256"):
        raise RuntimeError("pinned SWE-Gym contract changed")
    tasks=contract.get("tasks")
    environments=contract.get("environments")
    if not isinstance(tasks,dict) or not isinstance(environments,dict) or not tasks or not environments:
        raise RuntimeError("unexpected SWE-Gym Lite contract coverage")
    # Conda mutations after environment creation would make an image-derived
    # environment lock ambiguous. The pinned task setup recipes currently
    # contain none; fail closed if that ever changes.
    for logical,task in tasks.items():
        for command_text in task.get("repo_script_list",[]):
            if re.search(r"\bconda\s+(?:create|install|update|remove)\b",command_text):
                raise RuntimeError("task repo setup mutates Conda: "+logical)
    task_ids={env:[] for env in environments}
    for logical,task in tasks.items():
        env=task.get("env_hash")
        if env not in task_ids:
            raise RuntimeError("task references unknown environment: "+logical)
        task_ids[env].append(logical)
    if any(not rows for rows in task_ids.values()):
        raise RuntimeError("environment has no task image candidate")

    if args.repair_existing:
        if previous_bytes is None:
            raise RuntimeError('existing Conda lock is required')
        lock = json.loads(previous_bytes)
        if (lock.get('schema') != 1 or lock.get('kind') != 'swe-gym-lite-conda-image-lock'
                or lock.get('contract_sha256') != contract_sha
                or lock.get('platform') != pins['conda_platform']
                or lock.get('image_prefix') != pins['evaluation_image_prefix']
                or set(lock['environments']) != set(environments)):
            raise RuntimeError('existing Conda lock differs from contract')
        for key, row in lock['environments'].items():
            if (row['instance_id'] not in task_ids[key] or row['image'] != image_name(row['instance_id'])
                    or not re.fullmatch(r'sha256:[0-9a-f]{64}', row['image_digest'])
                    or row['recipe_sha256'] != fingerprint(environments[key]['original_script'])
                    or [tx['key'] for tx in row['transactions']] != transaction_keys(key, environments[key]['original_script'])):
                raise RuntimeError('existing lock image/recipe provenance differs: ' + key)
        referenced = {sha for row in lock['environments'].values() for tx in row['transactions'] for sha in tx['packages']}
        if referenced != set(lock['artifacts']):
            raise RuntimeError('existing lock archive coverage differs')
        write_lock(lock_path, validate_abi(root, lock, environments, args), previous_bytes)
        return

    docker=docker_command()
    artifacts={}
    locked_envs={}
    for index,(env_hash,entry) in enumerate(sorted(environments.items()),1):
        script=entry.get("original_script")
        if not isinstance(script,list) or any(not isinstance(x,str) for x in script):
            raise RuntimeError("invalid environment recipe: "+env_hash)
        expected_keys=transaction_keys(env_hash,script)
        instance_id,image=choose_image(docker,task_ids[env_hash])
        existed=image_exists_locally(docker,image)
        print(f"[conda-lock] {index}/{len(environments)} {env_hash} <- {instance_id}",flush=True)
        try:
            command(docker,"pull",image,timeout=7200)
            immutable=image_digest(docker,image)
            payload=extract_image(docker,image)
        finally:
            if not args.keep_images and not existed:
                command(docker,"image","rm",image,check=False,timeout=300)
        raw_records=payload.get("records")
        if not isinstance(raw_records,dict) or not raw_records:
            raise RuntimeError("image contains no historical Conda package metadata")
        records={dist:complete_record(raw) for dist,raw in raw_records.items()}
        for dist,record in records.items():
            if dist_name(record)!=dist:
                raise RuntimeError("history distribution identity differs from repodata: "+dist)
        snapshots=parse_history(payload.get("history",""),records)
        if len(snapshots)!=len(expected_keys):
            raise RuntimeError(
                f"{env_hash}: expected {len(expected_keys)} Conda transactions from contract, "
                f"image history contains {len(snapshots)}"
            )
        final_payload=payload.get("final")
        if not isinstance(final_payload,list) or not final_payload:
            raise RuntimeError("image final Conda metadata is empty")
        final_records=[complete_record(row) for row in final_payload]
        if {dist_name(x) for x in final_records} != set(snapshots[-1]):
            raise RuntimeError("image final conda-meta differs from replayed Conda history: "+env_hash)

        transactions=[]
        for key,snapshot in zip(expected_keys,snapshots):
            shas=[]
            names=set()
            for dist in snapshot:
                record=records[dist]
                sha=record["sha256"]
                if record["name"] in names:
                    raise RuntimeError("duplicate package name in Conda environment state")
                names.add(record["name"])
                previous=artifacts.setdefault(sha,record)
                if previous!=record:
                    raise RuntimeError("same SHA-256 has conflicting Conda package metadata")
                shas.append(sha)
            py=[records[dist]["version"] for dist in snapshot if records[dist]["name"]=="python"]
            if len(py)!=1:
                raise RuntimeError("Conda transaction does not contain exactly one Python package")
            match=re.match(r"^(\d+)\.(\d+)",py[0])
            if not match:
                raise RuntimeError("invalid Python version in Conda transaction")
            major_minor=match.group(1)+"."+match.group(2)
            transactions.append({"key":key,"python":major_minor,"packages":shas})
        if transactions[-1]["python"]!=python_version(script):
            raise RuntimeError("image final Python differs from pinned environment recipe: "+env_hash)
        locked_envs[env_hash]={
            "instance_id":instance_id,
            "image":image,
            "image_digest":immutable,
            "recipe_sha256":fingerprint(script),
            "transactions":transactions,
        }

    referenced={sha for row in locked_envs.values() for tx in row["transactions"] for sha in tx["packages"]}
    if referenced!=set(artifacts):
        raise RuntimeError("Conda lock contains unreferenced or missing artifact records")
    image_prefix,target_platform=pinned_target()
    lock={
        "schema":1,
        "kind":"swe-gym-lite-conda-image-lock",
        "platform":target_platform,
        "contract_sha256":contract_sha,
        "image_prefix":image_prefix,
        "artifacts":{key:artifacts[key] for key in sorted(artifacts)},
        "environments":{key:locked_envs[key] for key in sorted(locked_envs)},
    }
    lock = validate_abi(root, lock, environments, args)
    write_lock(lock_path, lock, previous_bytes)
    print("[conda-lock] environments",len(locked_envs),"transactions",
          sum(len(x["transactions"]) for x in locked_envs.values()),
          "unique archives",len(artifacts),flush=True)


if __name__=="__main__":
    main()

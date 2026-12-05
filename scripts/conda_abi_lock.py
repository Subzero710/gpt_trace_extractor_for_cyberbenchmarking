"""Maintenance-time search over authenticated historical Conda archives."""
from __future__ import annotations

import hashlib
import heapq
import json
import os
import re
import runpy
import shlex
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path


class RelocationConflict(RuntimeError):
    def __init__(self, owners, diagnostic):
        super().__init__(diagnostic)
        self.owners = tuple(dict.fromkeys(owners))


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def package_identity(record):
    return tuple(record[k] for k in ('name', 'version', 'build'))


def archive_index(path):
    def read(stream):
        with tarfile.open(fileobj=stream, mode='r|*') as tar:
            for member in tar:
                if member.name.removeprefix('./') == 'info/index.json':
                    if not member.isfile():
                        raise RuntimeError('invalid Conda index member: ' + str(path))
                    return json.load(tar.extractfile(member))
        raise RuntimeError('missing Conda index: ' + str(path))
    if path.name.endswith('.tar.bz2'):
        with path.open('rb') as stream:
            return read(stream)
    if path.suffix != '.conda':
        raise RuntimeError('unsupported Conda archive: ' + str(path))
    import zstandard
    with zipfile.ZipFile(path) as archive:
        members = [name for name in archive.namelist() if name.startswith('info-') and name.endswith('.tar.zst')]
        if len(members) != 1:
            raise RuntimeError('ambiguous Conda index: ' + str(path))
        with archive.open(members[0]) as compressed, zstandard.ZstdDecompressor().stream_reader(compressed) as stream:
            return read(stream)


def archive_path(root, record):
    sha = record['sha256']
    if not re.fullmatch(r'[0-9a-f]{64}', sha):
        raise RuntimeError('invalid Conda archive digest')
    filename = record['url'].rsplit('/', 1)[-1]
    stem = '-'.join(package_identity(record))
    if filename not in (stem + '.conda', stem + '.tar.bz2') or Path(filename).name != filename:
        raise RuntimeError('archive filename does not match package identity')
    return root / sha / filename


def catalog(lock, root):
    from conda.models.records import PackageRecord
    result, identities = {}, {}
    for sha, record in sorted(lock['artifacts'].items()):
        if sha != record['sha256']:
            raise RuntimeError('archive key differs from digest')
        path = archive_path(root, record)
        if path.is_symlink() or not path.is_file() or digest(path) != sha:
            raise RuntimeError('archive bytes differ from historical lock: ' + str(path))
        metadata = archive_index(path)
        if package_identity(metadata) != package_identity(record) or ('subdir' in metadata and metadata['subdir'] != record['subdir']):
            raise RuntimeError('archive metadata differs from historical lock: ' + str(path))
        # Package metadata, not current mutable channel repodata, supplies dependencies.
        values = {key: metadata[key] for key in ('name', 'version', 'build', 'build_number',
                  'depends', 'constrains', 'features', 'track_features', 'noarch', 'timestamp') if key in metadata}
        prec = PackageRecord(**values, subdir=record['subdir'], channel=record['channel'], url=record['url'], fn=path.name,
                             sha256=sha, size=path.stat().st_size)
        if prec in identities and identities[prec] != sha:
            # .conda and .tar.bz2 forms may share one solver identity. Ambiguous
            # bytes are not silently conflated, even if the build string agrees.
            raise RuntimeError('multiple archive digests for one Conda solver identity: ' + str(prec))
        identities[prec] = sha
        result[sha] = prec
    return result


def search(original, solve, validate, *, budget):
    """Best-first search of excluded archive sets; a bad replay is never accepted."""
    if type(budget) is not int or budget < 1:
        raise ValueError('ABI search budget must be positive')
    original = tuple(sorted(original))
    queue, seen, tested, conflicts = [], {frozenset()}, {}, []
    serial = 0

    def enqueue(excluded, failure):
        nonlocal serial
        # First exclude directly implicated archives. Every branch is an
        # explicit solver constraint, not a relaxation of the ELF check.
        owners = [sha for sha in failure.owners if sha not in excluded]
        if not owners:
            return
        for sha in owners:
            branch = excluded | {sha}
            if branch in seen:
                continue
            seen.add(branch)
            serial += 1
            heapq.heappush(queue, (len(branch), serial, branch))

    def check(candidate):
        candidate = tuple(sorted(candidate))
        if not candidate or len(set(candidate)) != len(candidate):
            raise RuntimeError('invalid candidate package inventory')
        if candidate not in tested:
            try:
                validate(candidate)
            except RelocationConflict as exc:
                tested[candidate] = exc
                conflicts.append({'packages': list(candidate), 'owners': list(exc.owners), 'diagnostic': str(exc)})
                print('[conda-abi] rejected relocation: ' + str(exc), file=sys.stderr, flush=True)
            else:
                tested[candidate] = None
        return tested[candidate]

    failure = check(original)
    if failure is None:
        return original, conflicts
    enqueue(frozenset(), failure)
    for _ in range(budget):
        if not queue:
            break
        _, _, excluded = heapq.heappop(queue)
        print('[conda-abi] excluded archive identities: ' + ','.join(sorted(excluded)), file=sys.stderr, flush=True)
        candidate = solve(excluded)
        if candidate is None:
            continue
        candidate = tuple(sorted(candidate))
        if excluded.intersection(candidate):
            raise RuntimeError('solver returned an excluded archive')
        failure = check(candidate)
        if failure is None:
            return candidate, conflicts
        enqueue(excluded, failure)
    raise RuntimeError('no validated historical Conda solution within search budget; first conflict: ' + str(conflicts[0]))


def recipe_specs(script, python, transaction, post_specs):
    from conda.env.env import from_yaml
    from conda.models.match_spec import MatchSpec
    documents = []
    creates = []
    for command in script:
        lines = command.splitlines()
        if lines:
            match = re.fullmatch(r"cat\s+<<['\"]?([A-Za-z0-9_]+)['\"]?\s*>\s*environment\.yml", lines[0])
            if match:
                if lines[-1] != match[1]:
                    raise RuntimeError('unterminated environment recipe')
                documents.append('\n'.join(lines[1:-1]))
                continue
        tokens = shlex.split(command)
        if tokens[:2] == ['conda', 'create']:
            creates.append(tokens[2:])
    if len(documents) == 1 and not creates:
        environment = from_yaml(documents[0])
        raw = list(environment.dependencies['conda'])
        channels = list(environment.channels)
    elif not documents and len(creates) == 1:
        raw, channels = [], []
        tokens = iter(creates[0])
        for token in tokens:
            if token in ('-n', '--name', '-p', '--prefix'):
                next(tokens)
            elif token in ('-y', '--yes', '-q', '--quiet'):
                continue
            elif token in ('-c', '--channel'):
                channels.append(next(tokens))
            elif token.startswith('-'):
                raise RuntimeError('unsupported Conda create option: ' + token)
            else:
                raw.append(token)
    else:
        raise RuntimeError('unsupported Conda environment recipe')
    specs = [MatchSpec(value) for value in raw]
    for additions in post_specs[:transaction]:
        updated = [MatchSpec(value) for value in additions]
        names = {spec.name for spec in updated}
        specs = [spec for spec in specs if spec.name not in names] + updated
    specs.append(MatchSpec(name='python', version=python + '.*'))
    return specs, channels


def make_solver(catalogue, original, specs, channels):
    from conda.base.context import context
    from conda.core.index import _supplement_index_with_system
    from conda.exceptions import ResolvePackageNotFound, UnsatisfiableError
    from conda.models.channel import Channel
    from conda.models.match_spec import MatchSpec
    from conda.resolve import Resolve
    # Respect the environment's channel policy, including nodefaults.
    allowed = [Channel(value) for value in channels if value != 'nodefaults']
    if 'nodefaults' not in channels:
        allowed.extend(Channel(value) for value in context.default_channels)
    canonical = {channel.canonical_name for channel in allowed}
    # Explicit channel-qualified specs are part of the original request.
    canonical.update(spec.get_exact_value('channel') for spec in specs if spec.get_exact_value('channel'))
    original_records = [catalogue[sha] for sha in original]
    root_names = {spec.name for spec in specs}
    originals = {prec.name: prec for prec in original_records}
    # Conda's target field prefers the existing archive without pinning its
    # version forever. Optional historical dependencies need not remain if a
    # different valid closure no longer needs them.
    preferences = [MatchSpec(name=prec.name, target=prec.dist_str(), optional=True)
                   for prec in original_records if prec.name not in root_names]
    required = tuple(specs)
    requested = [MatchSpec(spec, target=originals[spec.name].dist_str())
                 if spec.name in originals else spec for spec in required]

    def solve(excluded):
        index = {prec: prec for sha, prec in catalogue.items()
                 if sha not in excluded and prec.channel.canonical_name in canonical}
        _supplement_index_with_system(index)
        try:
            selected = Resolve(index, channels=tuple(allowed)).solve([*requested, *preferences])
        except (ResolvePackageNotFound, UnsatisfiableError):
            return None
        records = {prec.name: prec for prec in selected}
        if any(spec.name not in records or not spec.match(records[spec.name]) for spec in required):
            raise RuntimeError('Conda solution violates the original recipe')
        result = [prec.sha256 for prec in selected if not prec.name.startswith('__')]
        if not result or any(sha not in catalogue or sha in excluded for sha in result):
            raise RuntimeError('Conda solution escaped the authenticated historical index')
        return tuple(sorted(result))
    return solve


def installed_owners(prefix, packages, archive_root, artifacts):
    installed, owners = {}, {}
    for path in (prefix / 'conda-meta').glob('*.json'):
        record = json.loads(path.read_bytes())
        key = package_identity(record)
        if key in installed or key not in packages:
            raise RuntimeError('unexpected installed Conda package: ' + str(key))
        sha = packages[key]
        expected = archive_path(archive_root, artifacts[sha])
        if record.get('url') != expected.as_uri() or (record.get('sha256') and record['sha256'] != sha):
            raise RuntimeError('installed Conda archive origin differs: ' + str(key))
        installed[key] = record
        for name in record['files']:
            path = prefix / name
            if path.is_file():
                actual = path.resolve()
                if actual.is_relative_to(prefix):
                    owners.setdefault(actual, set()).add(packages[key])
    if set(installed) != set(packages):
        raise RuntimeError('exact archive replay inventory differs')
    return owners


def relocation_conflict(output, program, extension, owners):
    # Use the loader's mapped files and the consumer's DT_NEEDED edges.
    # The entire output is retained, not an arbitrary tail of the error.
    consumer = Path(extension or program)
    dynamic = subprocess.run(['readelf', '-d', '--wide', str(consumer)], check=True,
                             capture_output=True, text=True).stdout
    needed = set(re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic))
    direct, mapped = [], []
    for line in output.splitlines():
        match = re.match(r'^\s*(\S+)\s+=>\s+(/.*?)\s+\(0x[0-9a-f]+\)\s*$', line)
        if match:
            soname, path = match.groups()
            ids = sorted(owners.get(Path(path).resolve(), ()))
            mapped.extend(ids)
            if soname in needed:
                direct.extend(ids)
        else:
            match = re.match(r'^\s*(/.*?)\s+\(0x[0-9a-f]+\)\s*$', line)
            if match:
                mapped.extend(sorted(owners.get(Path(match[1]).resolve(), ())))
    root = sorted(owners.get(consumer.resolve(), ()))
    if not root:
        raise RuntimeError('relocation failure has no authenticated Conda consumer: ' + output)
    return RelocationConflict([*direct, *root, *mapped, *sorted(owners.get(Path(program).resolve(), ()))],
                              str(consumer) + ':\n' + output)


def probe(loader, program, env, owners, *, extension=None, search_paths=False):
    # Match the target's existing executable/extension traversal, but check
    # relocations unconditionally at maintenance time.
    if env.get('LD_AUDIT') or env.get('LD_PRELOAD'):
        raise RuntimeError('uncontrolled ELF audit/preload during validation')
    environment = {key: value for key, value in env.items() if not key.startswith('LD_DEBUG')}
    environment.update(LC_ALL='C', LD_TRACE_LOADED_OBJECTS='1', LD_WARN='yes', LD_BIND_NOW='yes')
    argv = [str(loader)]
    if extension is not None:
        if any(c.isspace() or c == ':' for c in str(extension)):
            raise RuntimeError('unsupported extension path')
        argv += ['--preload', str(extension)]
    argv += [str(program)]
    result = subprocess.run(argv, env=environment, capture_output=True, text=True, errors='replace')
    output = result.stdout + '\n' + result.stderr
    if re.search(r'=>\s+not found\s*$', output, re.M):
        raise RuntimeError('target OS/Conda library closure is incomplete; repair missing SONAMEs before ABI resolution: ' + output)
    if re.search(r'version [`\'\"][^\n]+?not found|undefined symbol:|symbol lookup error:|wrong ELF class|invalid ELF header', output, re.M):
        raise relocation_conflict(output, program, extension, owners)
    if result.returncode or not output.strip():
        raise RuntimeError('ELF loader failed: ' + output)
    if extension is not None and not any(line.strip().startswith(str(extension) + ' (') for line in output.splitlines()):
        raise RuntimeError('ELF loader did not map extension: ' + str(extension))
    return {}


def replay(candidate, lock, root, runtime, env_hash, work):
    packages = {package_identity(lock['artifacts'][sha]): sha for sha in candidate}
    if len(packages) != len(candidate) or len({key[0] for key in packages}) != len(candidate):
        raise RuntimeError('duplicate Conda package in ABI replay')
    with tempfile.TemporaryDirectory(dir=work, prefix='replay-') as name:
        folder = Path(name)
        prefix = folder / 'prefix'
        explicit = folder / 'explicit.txt'
        explicit.write_text('@EXPLICIT\n' + ''.join(archive_path(root, lock['artifacts'][sha]).as_uri() + '\n' for sha in candidate))
        conda = runtime['CONDA']
        env = runtime['build_limits']()
        env.update(CONDA_PKGS_DIRS=str(folder/'pkgs'), CONDA_OFFLINE='true', CONDA_NO_PLUGINS='true', CONDA_SOLVER='classic')
        subprocess.run([str(conda), 'create', '--offline', '--yes', '--prefix', str(prefix), '--file', str(explicit)],
                       env=env, check=True, stdout=sys.stderr)
        owners = installed_owners(prefix, packages, root, lock['artifacts'])
        scope = runtime['_environment_native_scope'](env_hash)
        runtime['_private_os_tools']()['install_private_activation'](prefix, scope)
        # Reuse the production root discovery and exact activation logic, not
        # a package-name allowlist or a separate approximation of the loader.
        verify = runtime['verify_native_elf']
        globals_ = verify.__globals__
        previous = globals_['_elf_loader_missing']
        globals_['_elf_loader_missing'] = lambda loader, program, env, **kwargs: probe(loader, program, env, owners, **kwargs)
        try:
            if verify(prefix, scope=scope):
                raise RuntimeError('unresolved native requirements in ABI replay')
        finally:
            globals_['_elf_loader_missing'] = previous


def worker(request_path, result_path):
    request = json.loads(Path(request_path).read_bytes())
    lock = request['lock']
    root = Path(request['archives'])
    runtime = runpy.run_path(request['runtime'])
    from conda import __version__ as conda_version
    pinned = re.fullmatch(r'Miniconda3-py\d+_(.+)-\d+-Linux-[A-Za-z0-9_]+\.sh', request['bootstrap'])
    if not pinned or conda_version != pinned[1]:
        raise RuntimeError('ABI validation requires the versioned Miniconda solver')
    if not Path('/opt/swe-gym-lite/os-manifest.json').is_file():
        raise RuntimeError('ABI validation requires the prepared target OS closure')
    manifest = json.loads(Path('/opt/swe-gym-lite/os-manifest.json').read_bytes())
    runtime['_private_os_tools']()['_validate_installed_manifest'](manifest, compare_final=True)
    target = {'os_manifest_sha256': digest('/opt/swe-gym-lite/os-manifest.json'),
              'runtime_sha256': digest(request['runtime']),
              'os_packages_sha256': digest(Path(request['runtime']).with_name('os_packages.py')),
              'validator_sha256': digest(__file__)}
    with tempfile.TemporaryDirectory(prefix='conda-abi-') as directory:
        work = Path(directory)
        catalogue = catalog(lock, root)
        receipts = {}
        for env_hash, environment in sorted(lock['environments'].items()):
            original = environment['transactions']
            rows = []
            for index, tx in enumerate(original):
                print('[conda-abi]', tx['key'], file=sys.stderr, flush=True)
                solver = None
                def solve(excluded):
                    nonlocal solver
                    if solver is None:
                        specs, channels = recipe_specs(request['recipes'][env_hash], tx['python'], index,
                                                       request['post_specs'][env_hash])
                        solver = make_solver(catalogue, tx['packages'], specs, channels)
                    return solver(excluded)
                def validate(candidate):
                    replay(candidate, lock, root, runtime, env_hash, work)
                selected, conflicts = search(tx['packages'], solve, validate, budget=request['budget'])
                row = {**tx, 'packages': sorted(selected, key=lambda sha: catalogue[sha].name)}
                rows.append(row)
                receipts[tx['key']] = {'original': tx, 'validated': row, 'conflicts': conflicts}
                Path(result_path).with_suffix('.partial.json').write_text(json.dumps(receipts, sort_keys=True))
            environment['transactions'] = rows
        result = {'schema': 1, 'transactions': receipts, 'target': target, 'conda_version': subprocess.check_output(
                  [str(runtime['CONDA']), '--version'], text=True).strip()}
        Path(result_path).write_text(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    worker(*sys.argv[1:])

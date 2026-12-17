"""Maintenance-time search over authenticated historical Conda archives."""
from __future__ import annotations

import contextlib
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


class UnsatisfiableBranch(RuntimeError):
    pass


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


def catalog(lock, root, *, observe=contextlib.nullcontext):
    from conda.models.records import PackageRecord
    result, identities = {}, {}
    for sha, record in sorted(lock['artifacts'].items()):
        with observe('Conda archive metadata'):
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


def search(original, solve, validate, *, budget, historical=()):
    """Explore exact historical closures and solver branches under one budget."""
    if type(budget) is not int or budget < 1:
        raise ValueError('ABI search budget must be positive')
    original = tuple(sorted(original))
    queue, seen, tested, conflicts = [], {frozenset()}, {}, []
    serial = 0
    branches = []
    historical_trials = 0
    last_unsatisfiable = None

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
            heapq.heappush(queue, (1, len(branch), serial, branch))

    def check(candidate):
        candidate = tuple(sorted(candidate))
        if not candidate or len(set(candidate)) != len(candidate):
            raise RuntimeError('invalid candidate package inventory')
        if candidate not in tested:
            try:
                validate(candidate)
            except RelocationConflict as exc:
                if not exc.owners or not set(exc.owners) <= set(candidate):
                    raise RuntimeError('invalid Conda relocation ownership') from exc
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
    observed = {tuple(sorted(candidate)) for candidate in historical} - {original}
    for candidate in sorted(observed):
        if not candidate or len(set(candidate)) != len(candidate):
            raise RuntimeError('invalid historical candidate package inventory')
        serial += 1
        distance = len(set(original).symmetric_difference(candidate))
        heapq.heappush(queue, (0, distance, serial, candidate))
    for _ in range(budget):
        if not queue:
            break
        kind, _, _, entry = heapq.heappop(queue)
        if kind == 0:
            historical_trials += 1
            print('[conda-abi] historical transaction candidate: ' +
                  hashlib.sha256(json.dumps(entry).encode()).hexdigest(), file=sys.stderr, flush=True)
            failure = check(entry)
            if failure is None:
                return entry, conflicts
            branches.append('relocation')
            enqueue(frozenset(), failure)
            continue
        excluded = entry
        print('[conda-abi] excluded archive identities: ' + ','.join(sorted(excluded)), file=sys.stderr, flush=True)
        try:
            candidate = solve(excluded)
        except UnsatisfiableBranch as exc:
            last_unsatisfiable = {'excluded': sorted(excluded), 'diagnostic': str(exc)}
            branches.append('unsatisfiable')
            continue
        candidate = tuple(sorted(candidate))
        if excluded.intersection(candidate):
            raise RuntimeError('solver returned an excluded archive')
        failure = check(candidate)
        if failure is None:
            return candidate, conflicts
        branches.append('relocation')
        enqueue(excluded, failure)
    status = 'search budget reached' if queue else 'search frontier exhausted'
    diagnostic = {'status': status, 'budget': budget, 'branches': len(branches),
                  'unsatisfiable': branches.count('unsatisfiable'),
                  'historical_trials': historical_trials,
                  'relocation_rejections': len(conflicts), 'remaining_branches': len(queue),
                  'first_conflict': {'owners': conflicts[0]['owners'], 'diagnostic': conflicts[0]['diagnostic']},
                  'last_conflict': {'owners': conflicts[-1]['owners'], 'diagnostic': conflicts[-1]['diagnostic']},
                  'last_unsatisfiable': last_unsatisfiable}
    raise RuntimeError('no validated historical Conda solution: ' + json.dumps(diagnostic, sort_keys=True))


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


def channel_policy(specs, channels):
    from conda.base.context import context
    from conda.models.channel import Channel
    allowed = [Channel(value) for value in channels if value != 'nodefaults']
    if 'nodefaults' not in channels:
        allowed.extend(Channel(value) for value in context.default_channels)
    canonical = {channel.canonical_name for channel in allowed}
    canonical.update(spec.get_exact_value('channel') for spec in specs if spec.get_exact_value('channel'))
    return allowed, canonical


def matches_historical_candidate(records, specs, canonical, virtual, match_spec):
    """Check recipe and target constraints of an image-observed exact closure.

    The historical installation is evidence of its dependency closure. Archive
    index.json is not the historical patched repodata: re-solving an observed
    closure against it would discard that evidence. Virtual requirements still
    need to hold on the current target.
    """
    by_name = {record.name: record for record in records}
    if len(by_name) != len(records):
        raise RuntimeError('historical candidate contains duplicate package names')
    if any(record.channel.canonical_name not in canonical for record in records):
        return False
    selected = {**by_name, **virtual}
    if any(spec.name not in selected or not spec.match(selected[spec.name]) for spec in specs):
        return False
    for record in records:
        for raw in record.depends:
            spec = match_spec(raw)
            if spec.name.startswith('__') and (spec.name not in virtual or not spec.match(virtual[spec.name])):
                return False
        for raw in record.constrains:
            spec = match_spec(raw)
            if spec.name.startswith('__') and spec.name in virtual and not spec.match(virtual[spec.name]):
                return False
    return True


def archive_metadata_disagreements(records, virtual, match_spec):
    """Explain raw index constraints that differ from an image-observed closure."""
    selected = {record.name: record for record in records}
    selected.update(virtual)
    result = []
    for record in records:
        for field in ('depends', 'constrains'):
            for raw in getattr(record, field):
                spec = match_spec(raw)
                actual = selected.get(spec.name)
                if actual is None and field == 'constrains':
                    continue
                if actual is None or not spec.match(actual):
                    result.append({'archive': record.sha256, 'field': field,
                                   'requirement': raw, 'selected': str(actual) if actual is not None else None})
    return result


def observed_candidates(sources, transaction, catalogue, specs, canonical, virtual,
                        match_spec, source_specs):
    original = set(transaction['packages'])
    root_names = {spec.name for spec in specs}
    result = set()
    for env_hash, rows in sorted(sources.items()):
        for index, row in enumerate(rows):
            packages = row['packages']
            if row['python'] != transaction['python'] or set(packages) == original:
                continue
            if not packages or len(packages) != len(set(packages)):
                raise RuntimeError('invalid historical source transaction inventory')
            if not set(packages) <= catalogue.keys():
                raise RuntimeError('historical source transaction escaped the target catalogue')
            records = [catalogue[sha] for sha in packages]
            if not matches_historical_candidate(records, specs, canonical, virtual, match_spec):
                continue
            # A larger unrelated recipe is not a valid donor merely because it
            # happens to contain every requested package. Preserve the root set.
            donor_specs = source_specs(env_hash, index, row['python'])
            if {spec.name for spec in donor_specs} != root_names:
                continue
            if not matches_historical_candidate(records, donor_specs, canonical, virtual, match_spec):
                continue
            result.add(tuple(sorted(packages)))
            print('[conda-abi] admitted historical candidate: ' + row['key'] +
                  ' for ' + transaction['key'], file=sys.stderr, flush=True)
    return sorted(result)


def historical_candidates(lock, transaction, catalogue, specs, channels, recipes, post_specs):
    from conda.core.index import _supplement_index_with_system
    from conda.models.match_spec import MatchSpec
    _, canonical = channel_policy(specs, channels)
    index = {}
    _supplement_index_with_system(index)
    virtual = {record.name: record for record in index.values() if record.name.startswith('__')}
    sources = lock.get('abi_provenance', {}).get('source_transactions',
        {key: row['transactions'] for key, row in lock['environments'].items()})
    def source_specs(env_hash, index, python):
        donor_specs, _ = recipe_specs(recipes[env_hash], python, index, post_specs[env_hash])
        return donor_specs
    candidates = observed_candidates(sources, transaction, catalogue, specs, canonical, virtual,
                                    MatchSpec, source_specs)
    # The raw archive index and the repodata used when an image was built are
    # distinct inputs. Surface any disagreement instead of reporting only UNSAT.
    for packages in (transaction['packages'], *candidates):
        records = [catalogue[sha] for sha in packages]
        disagreements = archive_metadata_disagreements(records, virtual, MatchSpec)
        if disagreements:
            print('[conda-abi] historical closure/raw archive metadata disagreement: ' +
                  json.dumps({'transaction': transaction['key'],
                              'inventory': hashlib.sha256(json.dumps(sorted(packages)).encode()).hexdigest(),
                              'disagreements': disagreements}, sort_keys=True), file=sys.stderr, flush=True)
    return candidates


def make_solver(catalogue, original, specs, channels):
    from conda.core.index import _supplement_index_with_system
    from conda.exceptions import ResolvePackageNotFound, UnsatisfiableError
    from conda.models.match_spec import MatchSpec
    from conda.resolve import Resolve
    allowed, canonical = channel_policy(specs, channels)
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
        except (ResolvePackageNotFound, UnsatisfiableError) as exc:
            raise UnsatisfiableBranch(str(exc)) from exc
        records = {prec.name: prec for prec in selected}
        if any(spec.name not in records or not spec.match(records[spec.name]) for spec in required):
            raise RuntimeError('Conda solution violates the original recipe')
        result = [prec.sha256 for prec in selected if not prec.name.startswith('__')]
        if not result or any(sha not in catalogue or sha in excluded for sha in result):
            raise RuntimeError('Conda solution escaped the authenticated historical index')
        return tuple(sorted(result))
    return solve


class _InstalledArchiveOwners:
    def __init__(self, prefix, records, observe):
        self.prefix = prefix
        self.records = records
        self.observe = observe
        self.owners = None

    def get(self, path, default=None):
        if self.owners is None:
            owners = {}
            for key, sha, files in self.records:
                label = ' '.join(key)
                with self.observe('Conda ownership inventory ' + label):
                    directories = {}
                    for name in files:
                        path_name = self.prefix / name
                        directories.setdefault(path_name.parent, []).append(path_name)
                for directory, paths in directories.items():
                    with self.observe('Conda ownership directory ' + label + ': ' + str(directory)):
                        for path_name in paths:
                            if path_name.is_file():
                                actual = path_name.resolve()
                                if actual.is_relative_to(self.prefix):
                                    owners.setdefault(actual, set()).add(sha)
            self.owners = owners
        return self.owners.get(path, default)


def installed_owners(prefix, packages, archive_root, artifacts, *, observe=contextlib.nullcontext):
    # The archive receipt is mandatory for every replay. Physical file ownership
    # is only needed to attribute a demonstrated relocation conflict.
    installed, records = set(), []
    for path in (prefix / 'conda-meta').glob('*.json'):
        with observe('Conda installed archive receipt ' + path.name):
            record = json.loads(path.read_bytes())
            key = package_identity(record)
            if key in installed or key not in packages:
                raise RuntimeError('unexpected installed Conda package: ' + str(key))
            sha = packages[key]
            expected = archive_path(archive_root, artifacts[sha])
            if record.get('url') != expected.as_uri() or (record.get('sha256') and record['sha256'] != sha):
                raise RuntimeError('installed Conda archive origin differs: ' + str(key))
            files = record['files']
            if not isinstance(files, list) or not all(isinstance(name, str) for name in files):
                raise RuntimeError('invalid installed Conda file inventory: ' + str(key))
            installed.add(key)
            records.append((key, sha, files))
    if installed != set(packages):
        raise RuntimeError('exact archive replay inventory differs')
    return _InstalledArchiveOwners(prefix, records, observe)


def relocation_conflict(output, program, extension, owners, *, run_command=subprocess.run):
    # Use the loader's mapped files and the consumer's DT_NEEDED edges.
    # The entire output is retained, not an arbitrary tail of the error.
    consumer = Path(extension or program)
    dynamic = run_command(['readelf', '-d', '--wide', str(consumer)], check=True,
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


def probe(loader, program, env, owners, *, extension=None, search_paths=False,
          run_command=subprocess.run, missing_probe=None):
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
    result = run_command(argv, env=environment, capture_output=True, text=True, errors='replace')
    output = result.stdout + '\n' + result.stderr
    if re.search(r'=>\s+not found\s*$', output, re.M):
        if missing_probe is not None:
            return missing_probe(loader, program, env, extension=extension, search_paths=search_paths)
        raise RuntimeError('target OS/Conda library closure is incomplete; repair missing SONAMEs before ABI resolution: ' + output)
    if re.search(r'version [`\'\"][^\n]+?not found|undefined symbol:|symbol lookup error:|wrong ELF class|invalid ELF header', output, re.M):
        raise relocation_conflict(output, program, extension, owners, run_command=run_command)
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


EFFECTIVE_LOCK = 'metadata/conda-effective-lock.json'
ABI_RESULT = 'metadata/conda-abi-result.json'


def python_archive(artifacts, packages):
    matches = [sha for sha in packages if artifacts[sha]['name'] == 'python']
    if len(matches) != 1:
        raise RuntimeError('Conda transaction must contain one exact Python archive')
    return matches[0]


def historical_artifacts(lock):
    artifacts = dict(lock['artifacts'])
    for sha, record in lock.get('abi_provenance', {}).get('unused_artifacts', {}).items():
        if sha in artifacts and artifacts[sha] != record:
            raise RuntimeError('conflicting historical archive metadata')
        artifacts[sha] = record
    return artifacts


def python_minor(artifacts, packages):
    version = artifacts[python_archive(artifacts, packages)]['version']
    if not isinstance(version, str) or re.fullmatch(r'\d+\.\d+\.\d+', version) is None:
        raise RuntimeError('invalid historical Python version')
    return version.rsplit('.', 1)[0]


def integrate_abi_result(lock, result):
    """Publish only a complete receipt for every original transaction."""
    if (result.get('schema') != 1 or not isinstance(result.get('conda_version'), str)
            or set(result.get('target', {})) != {'os_manifest_sha256', 'runtime_sha256', 'os_packages_sha256', 'validator_sha256'}
            or any(not re.fullmatch(r'[0-9a-f]{64}', str(value)) for value in result['target'].values())):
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
            if python_minor(original_artifacts, packages) != row['python']:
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


def validate_receipt(lock, transaction, receipt):
    if not isinstance(receipt, dict) or set(receipt) != {'original', 'validated', 'conflicts'}:
        raise RuntimeError('invalid Conda ABI transaction receipt')
    if receipt['original'] != transaction:
        raise RuntimeError('Conda ABI receipt has a different original transaction')
    selected = receipt['validated']
    if (not isinstance(selected, dict) or set(selected) != set(transaction)
            or any(selected[key] != transaction[key] for key in ('key', 'python'))):
        raise RuntimeError('Conda ABI receipt changes its transaction identity')
    artifacts = historical_artifacts(lock)
    def package_set(packages):
        if (not isinstance(packages, list) or not packages or len(packages) != len(set(packages))
                or any(sha not in artifacts for sha in packages)
                or len({artifacts[sha]['name'] for sha in packages}) != len(packages)
                or python_minor(artifacts, packages) != transaction['python']):
            raise RuntimeError('Conda ABI receipt escaped its historical target or Python minor')
        return set(packages)
    chosen = package_set(selected['packages'])
    rejected = receipt['conflicts']
    if not isinstance(rejected, list):
        raise RuntimeError('invalid Conda ABI rejection evidence')
    rejected_sets = []
    for conflict in rejected:
        if (not isinstance(conflict, dict) or set(conflict) != {'packages', 'owners', 'diagnostic'}
                or not isinstance(conflict['diagnostic'], str) or not conflict['diagnostic']
                or not isinstance(conflict['owners'], list) or not conflict['owners']):
            raise RuntimeError('invalid Conda ABI conflict')
        packages = package_set(conflict['packages'])
        if not set(conflict['owners']) <= packages or chosen == packages:
            raise RuntimeError('Conda ABI rejection has inconsistent ownership or selection')
        rejected_sets.append(packages)
    if chosen != set(transaction['packages']) and set(transaction['packages']) not in rejected_sets:
        raise RuntimeError('Conda ABI change lacks rejection of the original transaction')
    return receipt


def effective_lock(lock, result):
    expected = {tx['key']: tx for env in lock['environments'].values() for tx in env['transactions']}
    if set(result['transactions']) != set(expected):
        raise RuntimeError('incomplete Conda ABI validation coverage')
    for key, tx in expected.items():
        validate_receipt(lock, tx, result['transactions'][key])
    selected = integrate_abi_result(lock, result)
    # The historical source and complete receipt are separate immutable pool
    # inputs. Target proof hashes must not change the runtime lock when the
    # selected transactions and their exact archives have not changed.
    selected.pop('abi_provenance')
    return selected


def verify_pool_lock(source_root, pool_root, inventory):
    """Independently bind the effective lock to history, receipts and CAS inputs."""
    source_root, pool_root = Path(source_root), Path(pool_root)
    adapter = source_root / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    source = adapter / 'conda-lock.json'
    if source.is_symlink() or not source.is_file() or digest(source) != inventory['conda_lock_sha256']:
        raise RuntimeError('historical Conda lock differs from the verified pool contract')
    lock = json.loads(source.read_bytes())
    files = {row['path']: row for row in inventory['files']}
    def evidence(name):
        entry = files.get(name)
        path = pool_root / name
        if (entry is None or path.is_symlink() or not path.is_file()
                or not path.resolve().is_relative_to(pool_root.resolve())):
            raise RuntimeError('missing or unsafe Conda ABI pool evidence: ' + name)
        raw = path.read_bytes()
        if len(raw) != entry['size'] or hashlib.sha256(raw).hexdigest() != entry['sha256']:
            raise RuntimeError('Conda ABI pool evidence changed: ' + name)
        return json.loads(raw)
    receipt = evidence(ABI_RESULT)
    if (set(receipt) != {'schema', 'source_lock_sha256', 'apt_closure_sha256', 'result'}
            or receipt['schema'] != 1 or receipt['source_lock_sha256'] != inventory['conda_lock_sha256']
            or receipt['apt_closure_sha256'] != files['metadata/apt-closure.json']['sha256']):
        raise RuntimeError('Conda ABI receipt belongs to different exploration inputs')
    evidence('metadata/apt-closure.json')
    result = receipt['result']
    expected_sources = {'runtime_sha256': adapter / 'guest_runtime.py',
                        'os_packages_sha256': adapter / 'os_packages.py',
                        'validator_sha256': source_root / 'scripts/conda_abi_lock.py'}
    if any(result['target'].get(key) != digest(path) for key, path in expected_sources.items()):
        raise RuntimeError('Conda ABI receipt belongs to a different validator')
    import tomllib
    bootstrap = tomllib.loads((source_root / 'config/preparation.toml').read_text())['bootstrap']['miniconda_archive']
    pinned = re.fullmatch(r'Miniconda3-py\d+_(.+)-\d+-Linux-[A-Za-z0-9_]+\.sh', bootstrap)
    if not pinned or result['conda_version'] != 'conda ' + pinned[1]:
        raise RuntimeError('Conda ABI receipt belongs to a different solver')
    selected = effective_lock(lock, result)
    if evidence(EFFECTIVE_LOCK) != selected:
        raise RuntimeError('effective Conda lock differs from ABI receipts')
    transactions = {env: [tx['key'] for tx in row['transactions']] for env, row in selected['environments'].items()}
    if inventory['conda_transactions'] != transactions:
        raise RuntimeError('effective Conda transaction coverage differs from pool')
    expected = {tx['key']: tx['packages'] for row in selected['environments'].values() for tx in row['transactions']}
    observed = inventory['provenance']['conda']
    if set(observed) != set(expected) or any(set(observed[key]) != set(packages) for key, packages in expected.items()):
        raise RuntimeError('effective Conda transaction provenance differs from pool')
    for key, packages in expected.items():
        if evidence('metadata/conda-' + key + '.json') != [selected['artifacts'][sha] for sha in packages]:
            raise RuntimeError('effective Conda transaction metadata differs: ' + key)
    for sha, record in selected['artifacts'].items():
        obj = inventory['objects'].get(sha)
        if (obj is None or obj['sha256'] != sha or obj['path'] != f'objects/sha256/{sha[:2]}/{sha}'
                or files.get(obj['path']) != obj or inventory['url_index'].get(record['url']) != sha):
            raise RuntimeError('effective Conda lock lacks its exact CAS archive: ' + sha)
    return pool_root / EFFECTIVE_LOCK, selected


class MissingNativeLibraries(RuntimeError):
    def __init__(self, requirements):
        super().__init__('Conda ABI exploration requires target native libraries')
        self.requirements = requirements


def explore_transactions(lock, recipes, post_specs, *, validate, catalogue, budget,
                         completed, checkpoint, observe=contextlib.nullcontext):
    """Use the original transaction first, then the existing evidence-driven solver.

    Missing SONAMEs are resolved by the broker before searching another closure.
    Python's recipe-constrained minor is preserved; exact interpreter identity
    is derived only after validation of the selected transaction.
    """
    artifacts = historical_artifacts(lock)
    receipts, pending, missing = {}, [], {}
    def retain(tx, packages, conflicts):
        ordered = tx['packages'] if set(packages) == set(tx['packages']) else sorted(packages, key=lambda sha: artifacts[sha]['name'])
        receipt = validate_receipt(lock, tx, {'original': tx, 'validated': {**tx, 'packages': ordered}, 'conflicts': conflicts})
        checkpoint(tx['key'], receipt)
        receipts[tx['key']] = receipt
    def collect(exc):
        for key, paths in exc.requirements.items():
            if key in missing and missing[key] != paths:
                raise RuntimeError('conflicting Conda ABI native observations')
            missing[key] = paths
    for env_hash, env in sorted(lock['environments'].items()):
        for index, tx in enumerate(env['transactions']):
            key = tx['key']
            if key in completed:
                receipts[key] = validate_receipt(lock, tx, completed[key])
                continue
            try:
                validate(env_hash, tx, tx['packages'])
            except MissingNativeLibraries as exc:
                collect(exc)
            except RelocationConflict as exc:
                pending.append((env_hash, index, tx, exc))
            else:
                retain(tx, tx['packages'], [])
    if missing:
        raise MissingNativeLibraries(missing)
    if not pending:
        return receipts
    candidates = catalogue()
    for env_hash, index, tx, failure in pending:
        print('[conda-abi] exploring transaction: ' + tx['key'], file=sys.stderr, flush=True)
        domain = {sha: record for sha, record in candidates.items()
                  if artifacts[sha]['name'] != 'python'
                  or python_minor(artifacts, [sha]) == tx['python']}
        with observe('Conda ABI recipe constraints'):
            specs, channels = recipe_specs(recipes[env_hash], tx['python'], index, post_specs[env_hash])
            historical = historical_candidates(lock, tx, domain, specs, channels, recipes, post_specs)
        solver = None
        def resolve(excluded):
            nonlocal solver
            with observe('Conda ABI solver branch'):
                if solver is None:
                    solver = make_solver(domain, tx['packages'], specs, channels)
                return solver(excluded)
        def check(packages):
            if set(packages) == set(tx['packages']):
                raise failure
            if python_minor(artifacts, packages) != tx['python']:
                raise RuntimeError('Conda ABI solver changed the Python minor')
            validate(env_hash, tx, packages)
        try:
            packages, conflicts = search(tx['packages'], resolve, check, budget=budget, historical=historical)
        except MissingNativeLibraries as exc:
            collect(exc)
        else:
            retain(tx, packages, conflicts)
    if missing:
        raise MissingNativeLibraries(missing)
    return receipts


def explore_guest(request, runtime_module, pool, runtime):
    """Run in the existing unprivileged, offline metadata VM, not on Fossil."""
    from conda import __version__ as conda_version
    lock = request['lock']
    context = request['context']
    artifacts = historical_artifacts(lock)
    root = runtime['root'] / 'archives'
    conda = runtime_module.CONDA
    pinned = re.fullmatch(r'Miniconda3-py\d+_(.+)-\d+-Linux-[A-Za-z0-9_]+\.sh', context['bootstrap']['miniconda_archive'])
    if not pinned or conda_version != pinned[1]:
        raise RuntimeError('ABI exploration requires the versioned Miniconda solver')
    if Path(sys.executable).resolve() != (conda.parent / 'python').resolve():
        raise RuntimeError('ABI exploration is not running under the pinned Miniconda interpreter')
    observe = pool._registered_operation
    runtime['prefixes'] = {}
    accepted = set()
    runtime['env'].update(CONDA_OFFLINE='true', CONDA_NO_PLUGINS='true', CONDA_SOLVER='classic')
    original_limits = runtime_module.build_limits
    runtime_module.build_limits = lambda env=None: original_limits(runtime['env'] if env is None else env)
    runtime_module._template_operation = observe
    def run_command(argv, **kwargs):
        with observe('Conda ELF probe ' + Path(argv[0]).name):
            return subprocess.run(argv, timeout=pool._operation_timeout(), **kwargs)
    def run(*argv, cwd=None, env=None, input=None, elementary=False):
        return run_command(argv, cwd=cwd, env=runtime['env'] if env is None else env,
                           input=input, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    runtime_module.run = run
    # The production loader exposes exact signed-Contents search paths.
    # Its missing-library path takes precedence over a relocation rejection.
    def missing_probe(*args, **kwargs):
        try:
            return runtime_module._elf_loader_missing(*args, **kwargs)
        except runtime_module.NativeELFRelocationError as exc:
            if exc.requirements:
                return exc.requirements
            raise
    provided = set()
    def ensure_archives(packages):
        missing = sorted(set(packages) - provided)
        if missing:
            if runtime['_conda_archive_resolver'](missing) != missing:
                raise RuntimeError('Conda archive demand was not satisfied exactly')
            for sha in missing:
                path = archive_path(root, artifacts[sha])
                if path.is_symlink() or not path.is_file():
                    raise RuntimeError('missing demanded Conda archive: ' + sha)
            provided.update(missing)

    def catalogue():
        # Only a demonstrated relocation conflict enters historical solving.
        ensure_archives(artifacts)
        return catalog({'artifacts': artifacts}, root, observe=observe)

    def validate(env_hash, tx, candidate):
        packages = tx['packages'] if set(candidate) == set(tx['packages']) else sorted(candidate, key=lambda sha: artifacts[sha]['name'])
        identity = pool._conda_transaction_identity(packages)
        prefix = pool._metadata_prefix(runtime['guest_local'], identity)
        python_sha = python_archive(artifacts, packages)
        ensure_archives(packages)
        if identity not in runtime['prefixes']:
            runtime['prefixes'][identity] = pool._create_metadata_prefix(runtime, conda, packages, artifacts,
                                                                           artifacts[python_sha]['version'])
        try:
            owners = installed_owners(prefix, {package_identity(artifacts[sha]): sha for sha in packages}, root, artifacts, observe=observe)
            scope = runtime_module._environment_native_scope(env_hash)
            conflicts = []
            def loader_probe(loader, program, env, **kwargs):
                try:
                    return probe(loader, program, env, owners, run_command=run_command,
                                 missing_probe=missing_probe, **kwargs)
                except RelocationConflict as exc:
                    conflicts.append(exc)
                    return {}
            requirements = runtime_module.verify_native_elf(prefix, scope=scope, loader_probe=loader_probe)
            if requirements:
                raise MissingNativeLibraries(requirements)
            if conflicts:
                raise conflicts[0]
        except (RelocationConflict, MissingNativeLibraries):
            # Keep admitted prefixes for subsequent real Pip metadata. Rejected
            # trials have no reusable materialization in this guest.
            if identity not in accepted:
                import shutil
                with observe('discard rejected Conda trial prefix'):
                    shutil.rmtree(prefix)
                del runtime['prefixes'][identity]
            raise
        accepted.add(identity)
    def checkpoint(key, receipt):
        identity = request['identities'][key]
        pool.write_new(Path(request['checkpoint_root']) / (identity + '.json'),
                       json.dumps({'identity': identity, 'receipt': receipt}, sort_keys=True))
    with observe('Conda ABI target inventory'):
        manifest = runtime['guest_local'] / 'os-artifacts/manifest.json'
        manifest_sha = pool.digest(manifest)
    receipts = explore_transactions(lock, request['recipes'], request['post_specs'], validate=validate,
        catalogue=catalogue, budget=context['budget'],
        completed=request['completed'], checkpoint=checkpoint, observe=observe)
    result = {'schema': 1, 'transactions': receipts, 'conda_version': 'conda ' + conda_version,
              'target': {'os_manifest_sha256': manifest_sha,
                         'runtime_sha256': pool.digest(Path(runtime_module.__file__)),
                         'os_packages_sha256': pool.digest(Path(runtime_module.__file__).with_name('os_packages.py')),
                         'validator_sha256': pool.digest(Path(__file__))}}
    effective = effective_lock(lock, result)
    selected = {pool._conda_transaction_identity(tx['packages']) for env in effective['environments'].values() for tx in env['transactions']}
    return {'result': result, 'materialized': sorted(selected & accepted)}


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
        source_lock = {**lock, 'artifacts': historical_artifacts(lock)}
        def validate(env_hash, tx, candidate):
            replay(candidate, source_lock, root, runtime, env_hash, work)
        receipts = {}
        def checkpoint(key, receipt):
            receipts[key] = receipt
            Path(result_path).with_suffix('.partial.json').write_text(json.dumps(receipts, sort_keys=True))
        receipts = explore_transactions(lock, request['recipes'], request['post_specs'], validate=validate,
            catalogue=lambda: catalog(source_lock, root),
            budget=request['budget'], completed={}, checkpoint=checkpoint)
        result = {'schema': 1, 'transactions': receipts, 'target': target, 'conda_version': subprocess.check_output(
                  [str(runtime['CONDA']), '--version'], text=True).strip()}
        Path(result_path).write_text(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    worker(*sys.argv[1:])

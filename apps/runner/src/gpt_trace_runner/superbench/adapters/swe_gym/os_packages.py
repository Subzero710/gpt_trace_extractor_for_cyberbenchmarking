"""Two-phase APT closure resolution and network-disabled artifact replay."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import runpy
import signal
import subprocess
import shutil
import tempfile
from pathlib import Path

@contextlib.contextmanager
def _template_operation(name):
    if os.environ.get("GPTTRACE_TEMPLATE_TRACE") != "1":
        yield
        return
    with Path("/dev/ttyS0").open("w", buffering=1) as serial:
        serial.write("GPTTRACE_TEMPLATE begin " + name + "\n")
        try:
            yield
        finally:
            serial.write("GPTTRACE_TEMPLATE end " + name + "\n")


def _install_archives(command, log):
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    if env.get("GPTTRACE_TEMPLATE_TRACE") != "1":
        subprocess.run(command, env=env, check=True, stdout=log, stderr=subprocess.STDOUT)
        return
    bundle = Path("/opt/gpt-trace/bundle")
    limits = json.loads((bundle / "guest-contract.json").read_bytes())
    limit = int(env["GPTTRACE_TEMPLATE_TIMEOUT"])
    cleanup = limits["cleanup_timeout_seconds"]
    cadence = limits["progress_interval_seconds"]
    if not (type(cleanup) is type(cadence) is int and 1 <= cadence <= limit <= 180
            and 1 <= cleanup <= limit):
        raise RuntimeError("invalid offline APT package deadlines")

    def terminate(process):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=cleanup)

    run_install = runpy.run_path(str(bundle / "apt_downloads.py"))["run_install"]
    executable = command.index("apt-get")
    run_install(command[executable + 1:], launcher=command[:executable], limit=limit, cadence=cadence,
                observe=_template_operation, terminate=terminate, env=env, stdout=log, stderr=subprocess.STDOUT)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()


def installed():
    with _template_operation("apt-installed-inventory"):
        raw = subprocess.check_output(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n"], text=True)
    result = {}
    for line in raw.splitlines():
        name, version, arch, status = line.split("\t", 3)
        if status == "install ok installed":
            result[name] = {"version": version, "architecture": arch}
    return result


def deb_identity(path):
    with _template_operation("apt-package-identity"):
        raw = subprocess.check_output(["dpkg-deb", "-f", str(path), "Package", "Version", "Architecture"], text=True)
    values = {}
    for line in raw.splitlines():
        key, value = line.split(": ", 1)
        values[key.lower()] = value
    if set(values) != {"package", "version", "architecture"}:
        raise RuntimeError("invalid resolved Debian artifact metadata")
    return values


def verify_artifacts(folder, manifest):
    folder = Path(folder)
    artifacts = manifest.get("artifacts")
    if manifest.get("schema_version") != 1 or not isinstance(artifacts, dict) or not artifacts:
        raise RuntimeError("missing resolved OS package artifacts")
    if set(path.name for path in folder.glob("*.deb")) != set(artifacts):
        raise RuntimeError("missing/extra resolved .deb artifact")
    for name, record in artifacts.items():
        if not re.fullmatch(r"[A-Za-z0-9+._:%~\-]+\.deb", name):
            raise RuntimeError("unsafe resolved .deb filename")
        path = folder / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != record["size"] or digest(path) != record["sha256"]:
            raise RuntimeError("resolved .deb artifact integrity mismatch")
        if deb_identity(path) != {key: record[key] for key in ("package", "version", "architecture")}:
            raise RuntimeError("resolved .deb version/architecture mismatch")


def require_requested(requested, inventory):
    if (not isinstance(requested, list) or not requested or len(set(requested)) != len(requested)
            or not all(isinstance(name, str) and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?', name) for name in requested)):
        raise RuntimeError('invalid requested OS package roots')
    present = {identity for name, row in inventory.items()
               for identity in (name.split(':')[0], name.split(':')[0]+':'+row['architecture'])}
    missing = set(requested)-present
    if missing:
        raise RuntimeError('offline APT replay omitted requested packages: '+', '.join(sorted(missing)))


def native_requirement_paths(requirements):
    """Validate observed system-file lookup identities without accepting shell input."""
    if not isinstance(requirements, dict):
        raise RuntimeError('invalid native requirement set')
    result = {}
    for key, paths in requirements.items():
        if not isinstance(key, str) or ':' not in key:
            raise RuntimeError('invalid native requirement identity')
        kind, lookup = key.split(':', 1)
        name, separator, observation = lookup.partition('@')
        observation, scoped, scope = observation.partition('#')
        if scoped and (kind != 'soname' or not re.fullmatch(r'[0-9a-f]{64}', scope)):
            raise RuntimeError('invalid private ELF observation scope: ' + key)
        if (kind not in {'header', 'library', 'soname', 'tool', 'pkgconfig'} or not name
                or not re.fullmatch(r'[A-Za-z0-9_.+/-]+', name)
                or name.startswith('/') or any(part in {'', '.', '..'} for part in name.split('/'))
                or (kind != 'header' and '/' in name)
                or not isinstance(paths, list) or not paths
                or not all(isinstance(path, str) for path in paths)):
            raise RuntimeError('invalid native requirement: ' + key)
        suffixes = {name} if kind != 'library' else {'lib' + name + '.so', 'lib' + name + '.a'}
        valid = set()
        roots = ('usr/bin/', 'bin/', 'usr/sbin/', 'sbin/') if kind == 'tool' else ('usr/include/', 'usr/lib/', 'lib/', 'lib64/', 'usr/lib64/')
        if kind == 'pkgconfig':
            suffixes = {name + '.pc'}
            roots = ('usr/lib/', 'lib/', 'lib64/', 'usr/lib64/', 'usr/share/pkgconfig/')
        for path in paths:
            if (not re.fullmatch(r'[A-Za-z0-9_.+/-]+', path)
                    or path.startswith('/') or any(part in {'', '.', '..'} for part in path.split('/'))
                    or not path.startswith(roots)
                    or not any(path.endswith('/' + suffix) for suffix in suffixes)):
                raise RuntimeError('invalid native provider path: ' + path)
            valid.add(path)
        paths = sorted(valid)
        if separator:
            expected = hashlib.sha256(json.dumps(paths, separators=(',', ':')).encode()).hexdigest()
            if observation != expected:
                raise RuntimeError('native observation identity differs from its paths')
        result[key] = paths
    return dict(sorted(result.items()))

def native_request_batch(requirements, optional):
    requirements = native_requirement_paths(requirements)
    if (not isinstance(optional, (list, tuple, set, frozenset))
            or any(not isinstance(key, str) or key not in requirements or not key.startswith('header:') for key in optional)):
        raise RuntimeError('invalid optional native lookup identities')
    return {'requirements': requirements, 'optional': sorted(set(optional))}


def report_native_requirements(requirements, root):
    requirements = native_requirement_paths(requirements)
    if not requirements:
        raise RuntimeError('empty target native requirement report')
    token = os.environ.get('GPT_TRACE_NATIVE_ROUND')
    if not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{64}', token):
        raise RuntimeError('native requirement observation outside a bound preparation round')
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink():
        raise RuntimeError('unsafe target native report directory')
    path = root / 'native-requirements.json'
    fd, temporary = tempfile.mkstemp(prefix='.native-requirements-', dir=root)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'schema': 1, 'round': token, 'requirements': requirements}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(root, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)
    raise RuntimeError('target native dependency resolution required: ' + ', '.join(requirements))


def require_build_tools(root):
    requirements = {}
    for name in ('ccache',):
        if shutil.which(name) is not None:
            continue
        paths = set()
        for directory in os.environ['PATH'].split(os.pathsep):
            if not directory.startswith('/'):
                continue
            path = os.path.normpath(directory + '/' + name).lstrip('/')
            if path.startswith(('usr/bin/', 'bin/', 'usr/sbin/', 'sbin/')):
                paths.add(path)
                if path.startswith(('bin/', 'sbin/')):
                    paths.add('usr/' + path)
        paths = sorted(paths)
        identity = hashlib.sha256(json.dumps(paths, separators=(',', ':')).encode()).hexdigest()
        requirements['tool:' + name + '@' + identity] = paths
    if requirements:
        report_native_requirements(requirements, root)


def require_native_headers(providers, *, root=Path('/')):
    root = Path(root).resolve(strict=True)
    if not isinstance(providers, dict):
        raise RuntimeError('invalid native provider manifest')
    for identity, row in sorted(providers.items()):
        if not isinstance(row, dict):
            raise RuntimeError('invalid native provider: ' + identity)
        key = identity if ':' in identity else 'header:' + identity
        if '@' in key:
            observed = native_requirement_paths({key: row.get('observed_paths')})[key]
            unscoped = key.split('@', 1)[0]
            paths = native_requirement_paths({unscoped: row.get('paths')})[unscoped]
            if not set(paths) <= set(observed):
                raise RuntimeError('installed native provider paths exceed their observed search paths')
        else:
            paths = native_requirement_paths({key: row.get('paths')})[key]
        if row.get('placement') == 'isolated':
            if not key.startswith('soname:'):
                raise RuntimeError('non-ELF requirement cannot be isolated')
            continue
        if not any((root / relative).is_file() and
                   (root / relative).resolve(strict=True).is_relative_to(root) and
                   (not key.startswith('tool:') or os.access(root / relative, os.X_OK)) for relative in paths):
            raise RuntimeError('installed native header unavailable: ' + identity + ' from ' + row['package']
                               + ' (' + ', '.join(paths) + ')')


# A namespace deliberately outside all system loader paths. Only a benchmark
# invocation with an observed scope receives its directory in LD_LIBRARY_PATH.
PRIVATE_LIBRARY_ROOT = Path('/opt/swe-gym-native-libraries')


def native_scope(kind, identity):
    if kind not in {'environment', 'metadata'} or not isinstance(identity, str) or not identity:
        raise RuntimeError('invalid private ELF scope identity')
    return hashlib.sha256(json.dumps([kind, identity], separators=(',', ':')).encode()).hexdigest()


def scoped_native_requirements(requirements, scope):
    checked = native_requirement_paths(requirements)
    if scope is None:
        return checked
    if not isinstance(scope, str) or not re.fullmatch(r'[0-9a-f]{64}', scope):
        raise RuntimeError('invalid native observation scope')
    return native_requirement_paths({key + '#' + scope if key.startswith('soname:') else key: paths
                                     for key, paths in checked.items()})


def _private_library_records(manifest):
    providers = manifest.get('native_headers', {})
    seen = set()
    for filename, archive in sorted(manifest['artifacts'].items()):
        libraries = archive.get('private_libraries')
        if libraries is None:
            continue
        if not isinstance(libraries, dict) or not libraries:
            raise RuntimeError('invalid private ELF archive plan')
        for key, record in sorted(libraries.items()):
            provider = providers.get(key)
            if (key in seen or not key.startswith('soname:') or not isinstance(record, dict)
                    or set(record) != {'member', 'soname', 'sha256'}
                    or not isinstance(provider, dict) or provider.get('placement') != 'isolated'
                    or provider.get('package') != archive['package']
                    or provider.get('archive_sha256') != archive['sha256']):
                raise RuntimeError('private ELF plan differs from signed provider: ' + key)
            native_requirement_paths({key: provider['observed_paths']})
            soname = key.split('@', 1)[0].split(':', 1)[1]
            member = record['member']
            if (record['soname'] != soname or not re.fullmatch(r'[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)*', soname)
                    or not isinstance(member, str) or not re.fullmatch(r'[A-Za-z0-9_.+/-]+', member)
                    or any(part in ('', '.', '..') for part in member.split('/'))
                    or not member.startswith(('usr/lib/', 'lib/', 'usr/lib64/', 'lib64/'))
                    or not re.fullmatch(r'[a-f0-9]{64}', str(record['sha256']))
                    or not provider['paths'] or set(provider['paths']) != set(provider['archive_entries'])
                    or {entry['archive_target'] for entry in provider['archive_entries'].values()} != {member}):
                raise RuntimeError('invalid private ELF payload identity: ' + key)
            seen.add(key)
            scope = key.partition('#')[2]
            yield filename, scope, record, provider


def _private_directory(path):
    path = Path(path)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError('unsafe private ELF directory: ' + str(path))
    info = path.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError('private ELF directory is writable by another principal: ' + str(path))
    return path


def _private_file(path, sha=None):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('private ELF payload missing or unsafe: ' + str(path))
    info = path.stat()
    if info.st_uid != 0 or info.st_mode & 0o222:
        raise RuntimeError('private ELF payload is not immutable: ' + str(path))
    if sha is not None and digest(path) != sha:
        raise RuntimeError('private ELF payload differs from signed archive: ' + str(path))
    return path


def _verify_private_elf(path, soname):
    import sys
    def headers(binary):
        output = subprocess.check_output(['readelf', '-hW', str(binary)], text=True,
                                         env={**os.environ, 'LC_ALL': 'C'})
        return dict(line.strip().split(':', 1) for line in output.splitlines() if ':' in line)
    actual, target = headers(path), headers(sys.executable)
    if any(actual[key].strip() != target[key].strip() for key in ('Class', 'Data', 'Machine')):
        raise RuntimeError('private ELF architecture differs: ' + soname)
    if actual['Type'].strip().split()[0] != 'DYN':
        raise RuntimeError('private ELF is not a shared object: ' + soname)
    dynamic = subprocess.check_output(['readelf', '-dW', str(path)], text=True,
                                      env={**os.environ, 'LC_ALL': 'C'})
    if re.findall(r'\(SONAME\).*?\[([^\]]+)\]', dynamic) != [soname]:
        raise RuntimeError('private ELF SONAME differs: ' + soname)
    if any('/' in value for value in re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic)):
        raise RuntimeError('private ELF has a path-qualified dependency: ' + soname)
    for search in re.findall(r'\((?:RPATH|RUNPATH)\).*?\[([^\]]*)\]', dynamic):
        if any(part not in ('$ORIGIN', '${ORIGIN}') for part in search.split(':')):
            raise RuntimeError('private ELF has a nonlocal embedded search path: ' + soname)

def install_private_libraries(folder, manifest, *, root=None, verified_archives=False):
    import tarfile
    root = PRIVATE_LIBRARY_ROOT if root is None else Path(root)
    grouped = {}
    for filename, scope, record, provider in _private_library_records(manifest):
        if not scope:
            # Older observations had no consumer identity. Keep the signed
            # receipt but never activate it outside an observed consumer scope.
            continue
        # Do not shadow any system provider, including after an APT upgrade.
        if any(Path('/').joinpath(path).is_file() for path in provider['observed_paths']):
            raise RuntimeError('private ELF would shadow a system library: ' + record['soname'])
        grouped.setdefault(filename, []).append((scope, record))
    if not grouped:
        return
    root.mkdir(mode=0o755, exist_ok=True)
    _private_directory(root)
    objects = root/'objects'
    objects.mkdir(mode=0o755, exist_ok=True)
    _private_directory(objects)
    for filename, rows in sorted(grouped.items()):
        archive = Path(folder)/filename
        evidence = manifest['artifacts'][filename]
        with _template_operation('verify-private-elf-archive'):
            if archive.is_symlink() or not archive.is_file() or (not verified_archives and digest(archive) != evidence['sha256']):
                raise RuntimeError('private ELF archive differs from signed identity')
        members = {}
        for scope, record in rows:
            member, sha = record['member'], record['sha256']
            if member in members and members[member] != record:
                raise RuntimeError('ambiguous private ELF payload member')
            members[member] = record
        pending = {}
        for member, record in members.items():
            target = objects/record['sha256']
            if target.exists() or target.is_symlink():
                _private_file(target, record['sha256'])
            else:
                pending[member] = record
        if pending:
            with _template_operation('extract-private-elf-archive'):
                with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(archive)], stdout=subprocess.PIPE) as child:
                    try:
                        seen = set()
                        with tarfile.open(fileobj=child.stdout, mode='r|') as stream:
                            for item in stream:
                                name = item.name.removeprefix('./').rstrip('/')
                                if name not in pending:
                                    continue
                                if name in seen or not item.isfile():
                                    raise RuntimeError('invalid private ELF archive member: ' + name)
                                seen.add(name)
                                record = pending[name]
                                descriptor, raw = tempfile.mkstemp(prefix='.elf-', dir=objects)
                                temporary = Path(raw)
                                try:
                                    with os.fdopen(descriptor, 'wb') as output, stream.extractfile(item) as source:
                                        shutil.copyfileobj(source, output)
                                        output.flush()
                                        os.fchmod(output.fileno(), 0o444)
                                        os.fsync(output.fileno())
                                    if digest(temporary) != record['sha256']:
                                        raise RuntimeError('private ELF member SHA-256 differs')
                                    _verify_private_elf(temporary, record['soname'])
                                    target = objects/record['sha256']
                                    if target.exists():
                                        _private_file(target, record['sha256'])
                                    else:
                                        os.link(temporary, target)
                                finally:
                                    temporary.unlink(missing_ok=True)
                        while child.stdout.read(1048576):
                            pass
                        if child.wait() or seen != set(pending):
                            raise RuntimeError('private ELF archive extraction incomplete')
                    except BaseException:
                        child.kill()
                        raise
        for scope, record in rows:
            directory = root/scope
            directory.mkdir(mode=0o755, exist_ok=True)
            _private_directory(directory)
            source = _private_file(objects/record['sha256'])
            target = directory/record['soname']
            if target.exists() or target.is_symlink():
                if not _private_file(target).samefile(source):
                    raise RuntimeError('conflicting private ELF provider in one environment: ' + record['soname'])
            else:
                os.link(source, target)


def validate_private_libraries(manifest, *, root=None):
    root = PRIVATE_LIBRARY_ROOT if root is None else Path(root)
    planned = {}
    isolated = set()
    for filename, record in manifest['artifacts'].items():
        isolated.update(record.get('private_libraries', {}))
    if isolated != {key for key, row in manifest.get('native_headers', {}).items() if row.get('placement') == 'isolated'}:
        raise RuntimeError('private ELF manifest coverage differs from provider plan')
    for _filename, scope, record, _provider in _private_library_records(manifest):
        if scope:
            key = (scope, record['soname'])
            if key in planned and planned[key] != record['sha256']:
                raise RuntimeError('conflicting private ELF scope identity')
            planned[key] = record['sha256']
    if not planned:
        if root.exists() or root.is_symlink():
            raise RuntimeError('unplanned private ELF namespace')
        return
    _private_directory(root)
    objects = _private_directory(root/'objects')
    if {path.name for path in objects.iterdir()} != set(planned.values()):
        raise RuntimeError('private ELF object inventory differs from manifest')
    if {path.name for path in root.iterdir()} != {'objects'} | {scope for scope, _ in planned}:
        raise RuntimeError('private ELF scope inventory differs from manifest')
    verified = {sha: _private_file(objects/sha, sha) for sha in set(planned.values())}
    for scope in {scope for scope, _ in planned}:
        directory = _private_directory(root/scope)
        expected = {name: sha for (owner, name), sha in planned.items() if owner == scope}
        if {path.name for path in directory.iterdir()} != set(expected):
            raise RuntimeError('private ELF scope contains unplanned libraries')
        for name, sha in expected.items():
            if not _private_file(directory/name).samefile(verified[sha]):
                raise RuntimeError('private ELF scope inode differs from verified object')


def private_library_environment(scope, env, *, prefix=None, root=None):
    root = PRIVATE_LIBRARY_ROOT if root is None else Path(root)
    if not re.fullmatch(r'[0-9a-f]{64}', scope):
        raise RuntimeError('invalid private ELF activation scope')
    result = dict(env)
    previous = result.get('LD_LIBRARY_PATH', '').split(os.pathsep) if result.get('LD_LIBRARY_PATH') else []
    directory = root/scope
    for path in previous:
        if Path(path).is_relative_to(root) and Path(path) != directory:
            raise RuntimeError('another environment private ELF scope is active')
    if not directory.exists() and not directory.is_symlink():
        return result
    _private_directory(root)
    _private_directory(directory)
    if any(not Path(path).is_absolute() for path in previous):
        raise RuntimeError('relative library search path cannot be combined with a private ELF scope')
    search = [Path(path) for path in previous if Path(path) != directory]
    if prefix is not None:
        search.extend(Path(prefix)/name for name in ('lib', 'lib64'))
    for library in directory.iterdir():
        _private_file(library)
        if any((path/library.name).is_file() for path in search):
            raise RuntimeError('private ELF would shadow an environment library: ' + library.name)
    result['LD_LIBRARY_PATH'] = os.pathsep.join([*previous, str(directory)]) if str(directory) not in previous else os.pathsep.join(previous)
    return result


def install_private_activation(prefix, scope, *, root=None):
    root = PRIVATE_LIBRARY_ROOT if root is None else Path(root)
    prefix = Path(prefix)
    if not re.fullmatch(r'[0-9a-f]{64}', scope):
        raise RuntimeError('invalid Conda private ELF scope')
    directory = root/scope
    if not directory.exists() and not directory.is_symlink():
        return
    private_library_environment(scope, {}, prefix=prefix, root=root)
    import shlex
    quoted = shlex.quote(str(directory))
    # Conda copies untracked activation scripts when cloning an environment.
    # Restore the previous setting exactly on deactivation, not a global export.
    marker = 'GPTTRACE_PRIVATE_ELF_' + scope
    activation = (f'if [ "${{{marker}_ACTIVE-}}" != 1 ]; then\n'
                  f'  export {marker}_ACTIVE=1\n'
                  f'  export {marker}_SET="${{LD_LIBRARY_PATH+x}}"\n'
                  f'  export {marker}_OLD="${{LD_LIBRARY_PATH-}}"\n'
                  f'  case ":${{LD_LIBRARY_PATH-}}:" in *:{quoted}:*) ;;\n'
                  f'    *) export LD_LIBRARY_PATH="${{LD_LIBRARY_PATH:+$LD_LIBRARY_PATH:}}"{quoted} ;;\n'
                  '  esac\nfi\n')
    deactivation = (f'if [ "${{{marker}_ACTIVE-}}" = 1 ]; then\n'
                    f'  if [ "${{{marker}_SET-}}" = x ]; then export LD_LIBRARY_PATH="${{{marker}_OLD}}";\n'
                    '  else unset LD_LIBRARY_PATH; fi\n'
                    f'  unset {marker}_ACTIVE {marker}_SET {marker}_OLD\nfi\n')
    for name, contents in (('activate.d', activation), ('deactivate.d', deactivation)):
        target = prefix/'etc/conda'/name/'gpttrace-private-elf.sh'
        target.parent.mkdir(parents=True, exist_ok=True)
        if any(parent.is_symlink() for parent in (target, *target.parents)):
            raise RuntimeError('unsafe Conda activation path')
        if target.exists():
            if target.read_text() != contents:
                raise RuntimeError('Conda private ELF activation differs from scope')
        else:
            with target.open('x') as output:
                output.write(contents)
            target.chmod(0o444)


def _install_verified(folder, manifest):
    folder = Path(folder)
    empty = folder / "empty-lists"
    empty.mkdir(exist_ok=True)
    # No lists and no network: APT may resolve only the exact local .debs and
    # already-installed golden packages. Missing closure fails, never downloads.
    command = ["unshare", "--net", "apt-get", "-y", "--no-download", "--no-remove",
               "-o", "Acquire::Retries=0", "-o", "Dir::State::Lists=" + str(empty),
               "-o", "Dir::Cache::Archives=" + str(folder), "install"]
    command += [str(folder / name) for name, record in sorted(manifest["artifacts"].items())
                if 'private_libraries' not in record]
    if command[-1] != 'install':
        with (folder / "install.log").open("wb") as log:
            _install_archives(command, log)


def _validate_installed_manifest(manifest, *, compare_final):
    actual = installed()
    private_packages = {record['package'] for record in manifest['artifacts'].values() if 'private_libraries' in record}
    require_requested([name for name in manifest['requested'] if name not in private_packages], actual)
    validate_private_libraries(manifest)
    providers = manifest.get('native_headers', {})
    if not isinstance(providers, dict):
        raise RuntimeError('invalid native header provider manifest')
    identities = {(row['package'], row['sha256']) for row in manifest['artifacts'].values()}
    if any(not isinstance(row, dict) or (row.get('package'), row.get('archive_sha256')) not in identities
           for row in providers.values()):
        raise RuntimeError('native header provider is not part of the exact installed APT archive closure')
    require_native_headers(providers)
    if compare_final and actual != manifest["installed_after"]:
        raise RuntimeError("installed OS inventory differs from resolved artifact closure")
    return actual



def install(folder, manifest, *, compare_final=True):
    folder = Path(folder)
    verify_artifacts(folder, manifest)
    if installed() != manifest['installed_before']:
        raise RuntimeError('OS artifact replay does not start from the exact golden package inventory')
    _install_verified(folder, manifest)
    install_private_libraries(folder, manifest, verified_archives=True)
    return _validate_installed_manifest(manifest, compare_final=compare_final)


def additive_archive_delta(old, new):
    delta = {}
    for name, record in old.items():
        updated = new.get(name)
        if updated == record:
            continue
        if (not isinstance(updated, dict) or 'private_libraries' not in record
                or 'private_libraries' not in updated
                or {k:v for k,v in record.items() if k != 'private_libraries'} !=
                   {k:v for k,v in updated.items() if k != 'private_libraries'}
                or any(updated['private_libraries'].get(key) != value for key, value in record['private_libraries'].items())):
            return None
        delta[name] = updated
    delta.update({name: record for name, record in new.items() if name not in old})
    return delta


def additive_os_delta(previous, current):
    """Only append new packages; never reuse a checkpoint across changed inputs."""
    if (previous.get('schema_version') != 1 or current.get('schema_version') != 1
            or previous.get('installed_before') != current.get('installed_before')):
        return None
    old, new = previous['artifacts'], current['artifacts']
    before, after = previous['installed_after'], current['installed_after']
    delta = additive_archive_delta(old, new)
    if delta is None or any(after.get(name) != record for name, record in before.items()):
        return None
    if not delta or not set(previous['requested']) <= set(current['requested']):
        return None
    prior_packages = {(name.split(':')[0], row['architecture']) for name, row in before.items()}
    system_delta = [row for row in delta.values() if 'private_libraries' not in row]
    if any((row['package'], row['architecture']) in prior_packages for row in system_delta):
        return None
    added = {(name.split(':')[0], row['architecture'], row['version'])
             for name, row in after.items() if name not in before}
    expected = {(row['package'], row['architecture'], row['version']) for row in system_delta}
    if added != expected or len(expected) != len(system_delta):
        return None
    return delta


def extend(folder, previous, current):
    """Replay a proved additive APT transaction in an uncommitted common image."""
    folder = Path(folder)
    delta = additive_os_delta(previous, current)
    if delta is None:
        raise RuntimeError('common APT migration is not a strict additive transaction')
    delta_manifest = {**current, 'artifacts': delta}
    verify_artifacts(folder, delta_manifest)
    actual = installed()
    if actual == previous['installed_after']:
        _install_verified(folder, delta_manifest)
    elif actual != current['installed_after']:
        raise RuntimeError('common APT migration has an uncommitted package transaction; preserved')
    install_private_libraries(folder, delta_manifest, verified_archives=True)
    return _validate_installed_manifest(current, compare_final=True)


def resolve_from_pool(folder, source):
    """Produce the exact Kali OS manifest from host-fetched packages, offline.

    The input is an immutable SHA-256 manifest issued by the host acquisition
    phase; installation in this disposable Kali guest is only for validation.
    """
    import shutil
    folder = Path(folder)
    source = Path(source)
    if folder.is_symlink() or source.is_symlink():
        raise RuntimeError('unsafe OS replay input')
    evidence = json.loads((source / 'acquired.json').read_text())
    requested = evidence.get('requested')
    records = evidence.get('artifacts')
    if (not isinstance(requested, list) or not requested
            or not isinstance(records, dict) or not records):
        raise RuntimeError('acquired OS closure is incomplete')
    folder.mkdir(parents=True, exist_ok=True)
    before = installed()
    for filename, record in sorted(records.items()):
        if (not re.fullmatch(r'[A-Za-z0-9+._:%~\-]+\.deb', filename) or
                not isinstance(record, dict) or not re.fullmatch(r'[a-f0-9]{64}',
                str(record.get('sha256','')))):
            raise RuntimeError('invalid downloaded OS package')
        original = source / filename
        if original.is_symlink() or not original.is_file() or digest(original) != record['sha256']:
            raise RuntimeError('downloaded OS bytes differ')
        if deb_identity(original) != {k:record[k] for k in ('package','version','architecture')}:
            raise RuntimeError('downloaded OS package identity differs')
        with _template_operation("apt-copy-package"):
            shutil.copyfile(original, folder / filename)
    manifest = {'schema_version': 1, 'requested': requested,
                'installed_before': before, 'artifacts': records,
                'repository_metadata': evidence.get('repository_metadata', {}),
                **({'native_headers': evidence['native_headers']} if 'native_headers' in evidence else {})}
    manifest['installed_after'] = install(folder, manifest, compare_final=False)
    (folder / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, separators=(',',':')))
    return manifest

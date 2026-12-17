"""Standard-library guest recipes, invoked internally through exec_command.

This module adds no MCP tools. Offline setup uses package downloads collected
during the host build and a network namespace, so a missing cache fails closed.
"""
from __future__ import annotations

import errno
import contextlib
import hashlib
import json
import os
import re
import shlex
import signal
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
import runpy
import types
from pathlib import Path

ROOT = Path("/opt/swe-gym-lite")
CONDA = Path("/opt/miniconda3/bin/conda")
CONDA_TRACE = Path("/opt/gpt-trace/bundle/conda_trace.py")


def _conda_trace_command():
    return (str(CONDA.with_name("python")), "-I", "-B", str(CONDA_TRACE))


@contextlib.contextmanager
def _template_operation(label):
    if os.environ.get("GPTTRACE_TEMPLATE_TRACE") != "1":
        yield
        return
    with Path("/dev/ttyS0").open("w", buffering=1) as serial:
        serial.write("GPTTRACE_TEMPLATE begin " + label + "\n")
        try:
            yield
        finally:
            serial.write("GPTTRACE_TEMPLATE end " + label + "\n")


def _pip_processes(pid):
    rows = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            fields = (entry / 'stat').read_text().rsplit(') ', 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[3]) == pid and fields[0] != 'Z':
            rows[int(entry.name)] = (int(fields[1]), int(fields[19]), int(fields[11]) + int(fields[12]))
    return rows


def _run_elementary_pip(args, *, cwd, env, input, log=None):
    # A Pip invocation is orchestration. Only its active elementary children
    # (including the launcher when it is itself a leaf) consume wall budgets.
    limits = json.loads(Path('/opt/gpt-trace/bundle/guest-contract.json').read_bytes())
    limit = int(os.environ['GPTTRACE_TEMPLATE_TIMEOUT'])
    cadence = limits['progress_interval_seconds']
    cleanup = limits['cleanup_timeout_seconds']
    if not (type(cadence) is type(cleanup) is int and 1 <= cadence <= limit <= 180 and 1 <= cleanup <= limit):
        raise RuntimeError('invalid guest elementary deadlines')
    if input is not None:
        raise RuntimeError('elementary guest command does not accept stdin')
    ticks = os.sysconf('SC_CLK_TCK')
    with (tempfile.TemporaryFile() if log is None else contextlib.nullcontext(log)) as output, Path('/dev/ttyS0').open('w', buffering=1) as serial:
        process = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        active = {}
        parents_seen = set()
        def event(kind, marker):
            serial.write('GPTTRACE_TEMPLATE ' + kind + ' pip-' + str(marker[0]) + '-' + str(marker[1]) + '\n')
        try:
            while True:
                status = process.poll()
                rows = _pip_processes(process.pid)
                now = time.monotonic()
                parents = {row[0] for row in rows.values()}
                leaves = {(pid, row[1]) for pid, row in rows.items() if pid not in parents}
                parents_seen.update((pid, row[1]) for pid, row in rows.items() if pid in parents)
                for marker in tuple(active):
                    if marker not in leaves:
                        active.pop(marker)
                        event('end', marker)
                for marker in sorted(leaves):
                    if marker not in active:
                        age = 0 if marker in parents_seen else max(0, time.clock_gettime(time.CLOCK_BOOTTIME) - marker[1] / ticks)
                        active[marker] = now - age
                        event('begin', marker)
                    if now - active[marker] >= limit:
                        raise TimeoutError('guest elementary process exceeded deadline: ' + str(marker[0]))
                for pid, row in rows.items():
                    if (pid, row[1]) not in parents_seen and row[2] / ticks >= limit:
                        raise TimeoutError('guest elementary process exceeded CPU deadline: ' + str(pid))
                parents_seen.intersection_update((pid, row[1]) for pid, row in rows.items())
                if status is not None:
                    if rows:
                        raise RuntimeError('guest command exited with live descendants')
                    break
                remaining = min((limit - (now - start) for start in active.values()), default=limit)
                delay = min(cadence, max(0, remaining))
                try:
                    process.wait(timeout=delay)
                except subprocess.TimeoutExpired:
                    pass
            if log is not None:
                return status
            output.seek(0)
            data = output.read()
            if status:
                raise subprocess.CalledProcessError(status, args, output=data)
            return data
        except BaseException:
            if process.poll() is None or _pip_processes(process.pid):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + cleanup
                process.wait(timeout=cleanup)
                while _pip_processes(process.pid):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError('guest process group remained live after termination')
                    time.sleep(min(cadence, remaining))
            raise
        finally:
            for marker in active:
                event('end', marker)


def run(*args, cwd=None, env=None, input=None, elementary=False):
    if elementary and os.environ.get('GPTTRACE_TEMPLATE_TRACE') == '1':
        return _run_elementary_pip(args, cwd=cwd, env=env, input=input)
    if (os.environ.get("GPTTRACE_TEMPLATE_TRACE") == "1" and Path(args[0]) == CONDA
            and (args[1:2] == ("create",) or args[1:3] == ("env", "remove"))):
        return subprocess.run([*_conda_trace_command(), *args[1:]], cwd=cwd, env=env, input=input,
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
    name = re.sub(r"[^A-Za-z0-9._+-]", "-", Path(args[0]).name)[:100]
    with _template_operation("tool-" + name):
        return subprocess.run(args, cwd=cwd, env=env, input=input, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


SHARED_WARM_CACHE_ROOT = Path("/mnt/gpt-trace-warm-cache")
COMPILER_HASHES_PATH = Path("/run/gpt-trace-compiler-hashes.json")
TASK_INPUT_ROOT = Path("/opt/swe-gym-task")
BUILDER_WHEEL_STORE = TASK_INPUT_ROOT / "wheel-cas"
TASK_RUNTIME_SCHEMA = 10


def _phase(item, phase, state, elapsed=None):
    """Persist compact task timings and mirror them to the QEMU serial line."""
    record = {"instance_id": item.get("instance_id"), "phase": phase, "state": state,
              "time": time.time()}
    if elapsed is not None:
        record["elapsed_seconds"] = round(float(elapsed), 3)
    line = "GPTTRACE_PHASE " + json.dumps(record, sort_keys=True, separators=(",", ":"))
    try:
        (ROOT / "logs").mkdir(parents=True, exist_ok=True)
        with (ROOT / "logs/task-timings.jsonl").open("a") as output:
            output.write(line + "\n")
    except OSError:
        pass
    try:
        with Path("/dev/ttyS0").open("a") as output:
            output.write(line + "\n")
    except OSError:
        pass


def _timed(item, phase, callback):
    started = time.monotonic()
    _phase(item, phase, "start")
    try:
        result = callback()
    except BaseException:
        _phase(item, phase, "failed", time.monotonic() - started)
        raise
    _phase(item, phase, "done", time.monotonic() - started)
    return result


def _shared_warm_cache():
    value = os.environ.get("GPT_TRACE_SHARED_WARM_CACHE")
    if value != str(SHARED_WARM_CACHE_ROOT):
        return None
    if SHARED_WARM_CACHE_ROOT.is_symlink() or not SHARED_WARM_CACHE_ROOT.is_dir():
        raise RuntimeError("shared warm cache mount is unavailable")
    return SHARED_WARM_CACHE_ROOT


def configure_warm_wheel_context(item, artifact, common_identity):
    """Bind persistent Pip caching to authenticated immutable build inputs.

    The instance ID is not itself a cache key. Distinct source/recipe inputs
    must not share a Pip-built native wheel solely because the Python tag and
    distribution version match.
    """
    if not isinstance(common_identity, dict) or not all(
            re.fullmatch(r"[a-f0-9]{64}", str(common_identity.get(field, "")))
            for field in ("golden_sha256", "pool_inputs_sha256", "runtime_sha256")):
        raise RuntimeError("missing authenticated native wheel build context")
    sha = artifact.get("sha256")
    if not re.fullmatch(r"[a-f0-9]{64}", str(sha)):
        raise RuntimeError("invalid native wheel source identity")
    vcs = TASK_INPUT_ROOT / "vcs-index.json"
    if vcs.is_symlink() or not vcs.is_file():
        raise RuntimeError("missing frozen task VCS input")
    evidence = {"common": common_identity, "source_sha256": sha,
                "repo": item["repo"], "base_commit": item["base_commit"], "env_hash": item["env_hash"],
                "setup": item["repo_script_list"], "evaluation_setup": item["eval_setup_commands"],
                "vcs_sha256": stream_digest(vcs)}
    # Include the actual build environment, not a guessed list of relevant
    # flags. Do not expose its values in the persistent cache metadata.
    evidence["environment_sha256"] = hashlib.sha256(json.dumps(
        {key: value for key, value in build_limits().items() if key not in {"GPT_TRACE_WHEEL_BUILD_CONTEXT", "GPT_TRACE_COMPILER_GOLDEN_SHA256"}},
        sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    key = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    os.environ["GPT_TRACE_WHEEL_BUILD_CONTEXT"] = key
    os.environ["GPT_TRACE_COMPILER_GOLDEN_SHA256"] = common_identity["golden_sha256"]
    return key


def prime_shared_pip_cache(item):
    """Open the context-specific Pip cache; never import unscoped legacy wheels."""
    shared = _shared_warm_cache()
    if shared is None:
        return False
    context = os.environ.get("GPT_TRACE_WHEEL_BUILD_CONTEXT", "")
    if not re.fullmatch(r"[a-f0-9]{64}", context):
        raise RuntimeError("shared warm cache has no authenticated build context")
    path = shared / "pip-contexts" / context
    if any(parent.is_symlink() for parent in (path, path.parent)):
        raise RuntimeError("unsafe native wheel cache context")
    path.mkdir(parents=True, exist_ok=True)
    return True


def _compiler_conda_closure(prefix, records, executables):
    """Use the installed toolchain owners and their declared Conda dependencies."""
    prefix = Path(prefix).resolve(strict=True)
    wanted = set()
    for executable in executables:
        for path in (Path(executable).absolute(), Path(executable).resolve(strict=True)):
            if prefix in path.parents:
                wanted.add(path.relative_to(prefix).as_posix())
    owners = {}
    packages = {}
    for row in records:
        name = row.get('name')
        if not isinstance(name, str) or not name or name in packages:
            raise RuntimeError('invalid or duplicate installed Conda package record')
        files = row.get('files')
        dependencies = row.get('depends')
        if not isinstance(files, list) or not isinstance(dependencies, list):
            raise RuntimeError('installed Conda package lacks its file/dependency inventory: ' + name)
        packages[name] = row
        for path in wanted.intersection(files):
            owners.setdefault(path, set()).add(name)
    if set(owners) != wanted or any(len(names) != 1 for names in owners.values()):
        raise RuntimeError('target Conda compiler ownership is missing or ambiguous: ' + repr(sorted(wanted)))
    pending = {name for names in owners.values() for name in names}
    result = {}
    while pending:
        name = pending.pop()
        if name in result:
            continue
        row = packages.get(name)
        if row is None:
            raise RuntimeError('installed Conda toolchain dependency is absent: ' + name)
        result[name] = {key: row.get(key) for key in ('name', 'version', 'build', 'sha256', 'md5', 'url')}
        for dependency in row['depends']:
            if not isinstance(dependency, str) or not dependency.split():
                raise RuntimeError('invalid installed Conda toolchain dependency')
            dependency_name = dependency.split()[0]
            if not dependency_name.startswith('__') and dependency_name not in result:
                pending.add(dependency_name)
    return dict(sorted(result.items()))


def _compiler_command(arguments, ccache):
    """Normalize our explicit launcher syntax, never a masquerading compiler."""
    executable = shutil.which(arguments[0])
    if executable is None:
        raise RuntimeError('configured target compiler is missing: ' + arguments[0])
    if os.path.samefile(executable, ccache):
        # Exports use the explicit ccache executable followed by the actual
        # compiler and its arguments. Reactivation can retain that export.
        if Path(executable).name != Path(ccache).name or len(arguments) < 2 or arguments[1].startswith('-'):
            raise RuntimeError('ambiguous compiler cache launcher: ' + shlex.join(arguments))
        arguments = arguments[1:]
        executable = shutil.which(arguments[0])
        if executable is None:
            raise RuntimeError('configured target compiler is missing: ' + arguments[0])
        if os.path.samefile(executable, ccache):
            raise RuntimeError('nested compiler cache launcher')
    if Path(executable).name == Path(ccache).name:
        raise RuntimeError('configured compiler cache launcher differs from the selected executable')
    return [executable, *arguments[1:]]


def compiler_cache_exports():
    shared = _shared_warm_cache()
    if shared is None or not os.environ.get('CONDA_PREFIX'):
        raise RuntimeError('compiler cache requires the active target prefix and builder cache mount')
    prefix = Path(os.environ['CONDA_PREFIX'])
    if Path(sys.prefix).resolve() != prefix.resolve():
        raise RuntimeError('compiler cache was not configured by the active target interpreter')
    ccache = shutil.which('ccache')
    if ccache is None:
        raise RuntimeError('verified compiler cache executable is missing')
    folder = shared / 'compiler-objects'
    if folder.is_symlink():
        raise RuntimeError('unsafe shared compiler cache directory')
    folder.mkdir(exist_ok=True)
    hashes_path = COMPILER_HASHES_PATH
    if hashes_path.is_symlink():
        raise RuntimeError('unsafe guest compiler digest cache')
    hashes = json.loads(hashes_path.read_bytes()) if hashes_path.exists() else {}
    def signature(path):
        row = path.stat()
        return [row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns]
    def file_hash(path):
        path = Path(path).resolve(strict=True)
        key = str(path)
        before = signature(path)
        record = hashes.get(key)
        if (not isinstance(record, dict) or record.get('signature') != before
                or not re.fullmatch(r'[a-f0-9]{64}', str(record.get('sha256', '')))):
            value = stream_digest(path)
            if signature(path) != before:
                raise RuntimeError('compiler executable changed during hashing: ' + key)
            record = hashes[key] = {'signature': before, 'sha256': value}
        return record['sha256']
    metadata = prefix / 'conda-meta'
    if metadata.is_symlink() or not metadata.is_dir():
        raise RuntimeError('active target has no Conda package provenance')
    packages = []
    for path in sorted(metadata.glob('*.json')):
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('unsafe target Conda package record')
        packages.append(json.loads(path.read_bytes()))
    if not packages:
        raise RuntimeError('empty target Conda package provenance')
    # Transport evidence (Contents/Release hashes and provider observations)
    # cannot change compiler output. Keep the exact installed system inventory.
    os_manifest = json.loads((ROOT / 'os-manifest.json').read_bytes())
    installed = os_manifest['installed_after']
    if not isinstance(installed, dict) or not installed:
        raise RuntimeError('missing installed system package identities')
    golden_sha = os.environ.get('GPT_TRACE_COMPILER_GOLDEN_SHA256', '')
    if not re.fullmatch(r'[a-f0-9]{64}', golden_sha):
        raise RuntimeError('missing authenticated compiler Golden identity')
    identity = {'schema': 3, 'golden_sha256': golden_sha, 'os_packages': installed,
                'os_archives': os_manifest['artifacts'],
                'compiler_cache': file_hash(ccache), 'compilers': {}}
    variables = {}
    executables = set()
    for name in ('CC', 'CXX'):
        arguments = shlex.split(os.environ.get(name) or sysconfig.get_config_var(name) or '')
        if not arguments:
            if name == 'CC':
                raise RuntimeError('target interpreter has no configured C compiler')
            continue
        command = _compiler_command(arguments, ccache)
        executable = command[0]
        compiler_hash = file_hash(executable)
        if compiler_hash == identity['compiler_cache']:
            raise RuntimeError('configured compiler is a copy of the compiler cache launcher')
        toolchain = {'command': command, 'compiler': compiler_hash, 'programs': {}}
        executables.add(executable)
        for program in ('cc1', 'cc1plus', 'as'):
            result = subprocess.check_output(command + ['-print-prog-name=' + program], text=True).strip()
            selected = shutil.which(result) if result else None
            if selected is not None:
                executables.add(selected)
                toolchain['programs'][program] = {'path': selected, 'sha256': file_hash(selected)}
            else:
                toolchain['programs'][program] = {'reported': result}
        identity['compilers'][name] = toolchain
        variables[name] = shlex.join([ccache, *command])
    identity['conda_toolchain'] = _compiler_conda_closure(prefix, packages, executables)
    _durable_json(hashes_path, hashes)
    namespace = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    variables.update(CCACHE_DIR=str(folder), CCACHE_NAMESPACE=namespace,
                     CCACHE_COMPILERCHECK='content', CCACHE_NODIRECT='1',
                     CCACHE_HASHDIR='1', CCACHE_SLOPPINESS='')
    config = ROOT / 'compiler-cache.conf'
    contents = 'compiler_check = content\ndirect_mode = false\nhash_dir = true\nsloppiness =\n'
    if config.exists() or config.is_symlink():
        if config.is_symlink() or not config.is_file() or config.read_text() != contents:
            raise RuntimeError('compiler cache configuration differs')
    else:
        with config.open('x') as stream:
            stream.write(contents)
        config.chmod(0o444)
    variables['CCACHE_CONFIGPATH'] = str(config)
    commands = ['unset ' + key for key in sorted(os.environ) if key.startswith('CCACHE_')
                and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key)]
    commands.extend('export ' + key + '=' + shlex.quote(value) for key, value in sorted(variables.items()))
    return '\n'.join(commands)


def _compiler_cache_shell(prefix):
    code = "import runpy; print(runpy.run_path(" + repr(str(ROOT / 'runtime.py')) + ")['compiler_cache_exports']())"
    invoke = shlex.join([str(Path(prefix) / 'bin/python'), '-I', '-c', code])
    return 'cache_exports=$(' + invoke + '); eval "$cache_exports"; unset cache_exports'


def _with_compiler_cache(commands, prefix):
    if _shared_warm_cache() is None:
        return list(commands)
    result = []
    for line in commands:
        result.append(line)
        if line.strip() in ('conda activate testbed', 'source ' + str(CONDA.with_name('activate')) + ' testbed'):
            result.append(_compiler_cache_shell(prefix))
    return result


class RecipeFailure(RuntimeError):
    def __init__(self, context, observations, *, diagnostic, command=None):
        super().__init__(context + ': ' + diagnostic)
        self.native_observations = observations
        self.recipe_context = context
        self.recipe_diagnostic = diagnostic
        self.recipe_command = command


def _recipe_failure_details(output, marker, commands, *, native):
    output.seek(0)
    observations = set() if native else None
    failed = None
    start = 0
    offset = 0
    with _template_operation('scan-native-diagnostics'):
        pattern = re.compile(re.escape(marker) + r'([0-9]+)\r?\n')
        for raw in output:
            offset += len(raw)
            line = raw.decode(errors='replace')
            match = pattern.fullmatch(line)
            if match is not None and int(match[1]) < len(commands):
                failed = int(match[1])
                start = offset
                if observations is not None:
                    observations.clear()
            elif observations is not None:
                observations.update(_native_diagnostics(line))
    return failed, start, observations


def _template_script(commands, *, marker=None, failure_events=False):
    for index, command in enumerate(commands):
        if marker is not None:
            yield 'printf "\\n%s\\n" ' + shlex.quote(marker + str(index))
        # Each pinned recipe entry is a complete Bash fragment. Keep it in the
        # same shell so activation, variables, cwd and failure semantics persist.
        if command.startswith(str(CONDA) + " create "):
            yield shlex.join(_conda_trace_command()) + " " + command.removeprefix(str(CONDA) + " ")
            continue
        label = f"recipe-{index}"
        yield f"printf 'GPTTRACE_TEMPLATE begin {label}\\n' >/dev/ttyS0"
        if failure_events:
            yield "trap " + shlex.quote(f"printf 'GPTTRACE_TEMPLATE end {label}\\n' >/dev/ttyS0") + " EXIT"
        yield command
        if failure_events:
            yield "trap - EXIT"
        yield f"printf 'GPTTRACE_TEMPLATE end {label}\\n' >/dev/ttyS0"


def shell(commands, *, cwd, env=None, offline=False, log=None):
    marker = None
    traced = os.environ.get("GPTTRACE_TEMPLATE_TRACE") == "1"
    elementary = False
    native = bool(os.environ.get('GPT_TRACE_NATIVE_ROUND'))
    if traced:
        recipe_commands = list(commands)
        marker = 'GPTTRACE_RECIPE_' + os.urandom(16).hex() + '_'
        if any(command.startswith(str(CONDA) + ' create ') for command in recipe_commands):
            commands = _template_script(recipe_commands, marker=marker, failure_events=native)
        else:
            elementary = True
            commands = [fragment for index, command in enumerate(recipe_commands)
                        for fragment in (['printf "\\n%s\\n" ' + shlex.quote(marker + str(index)), command])]
    script = "set -eo pipefail\n" + "\n".join(commands) + "\n"
    if offline:
        script = "ip link set lo up\n" + script
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="swegym-recipe-", suffix=".sh") as recipe:
        recipe.write(script)
        recipe.flush()
        argv = ["/bin/bash", recipe.name]
        if offline:
            argv = ["unshare", "--net", *argv]
        with Path(log).open("w+b") if log else tempfile.TemporaryFile() as output:
            status = (_run_elementary_pip(argv, cwd=cwd, env=env, input=None, log=output) if elementary else
                      subprocess.run(argv, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT).returncode)
            if status:
                context = f"official setup failed ({status})"
                if log is not None:
                    context += f"; log={log}"
                start = 0
                observations = None
                command = None
                if marker is not None:
                    failed, start, observations = _recipe_failure_details(
                        output, marker, recipe_commands, native=native)
                    if failed is not None:
                        context += f"; command_index={failed}"
                        command = recipe_commands[failed]
                output.seek(0, os.SEEK_END)
                output.seek(max(start, output.tell()-16384))
                raise RecipeFailure(context, observations, diagnostic=output.read().decode(errors='replace'),
                                    command=command)


def stream_digest(path):
    digest = hashlib.sha256()
    with _template_operation("hash-artifact"), Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Build-only environment transformation: pinned official inputs stay byte-for-byte
# unchanged, while Python's final version is constrained before the first solve.
# Reproducibility records BOTH scripts and the solver policy in the guest image.
def locked_environment_script(env_hash, record, lock):
    """Construct an environment only from exact lock transaction archives."""
    if (not re.fullmatch(r"[a-f0-9]+", env_hash) or not isinstance(record, dict)
            or record.get("stored_name") != "swegym_" + env_hash):
        raise RuntimeError("environment identity differs from the pinned contract")
    row = lock.get("environments", {}).get(env_hash)
    if not isinstance(row, dict) or row.get("recipe_sha256") != hashlib.sha256(
            json.dumps(record.get("original_script"), sort_keys=True, separators=(",", ":")).encode()).hexdigest():
        raise RuntimeError("Conda lock recipe identity differs")
    transactions = row.get("transactions")
    if not isinstance(transactions, list) or not transactions:
        raise RuntimeError("Conda lock has no transactions for " + env_hash)
    final = transactions[-1]
    if final.get("python") != python_version_from_recipe(record.get("original_script", [])):
        raise RuntimeError("Conda lock final Python differs from recipe")
    package_files = []
    for package_sha in final.get("packages", []):
        artifact = lock.get("artifacts", {}).get(package_sha)
        if not isinstance(artifact, dict) or artifact.get("sha256") != package_sha:
            raise RuntimeError("Conda lock references an unknown archive")
        filename = str(artifact.get("url", "")).rsplit("/", 1)[-1]
        package_files.append("/opt/swe-gym-lock/" + package_sha + "/" + filename)
    if not package_files:
        raise RuntimeError("Conda lock transaction is empty")
    prefix = str(CONDA.parent.parent / "envs" / record["stored_name"])
    explicit = "/opt/swe-gym-lock/" + env_hash + ".explicit"
    lines = ["mkdir -p /opt/swe-gym-lock"]
    lines += ["test -f " + shlex.quote(path) for path in package_files]
    lines.append("rm -rf --one-file-system -- " + shlex.quote(prefix))
    lines += ["printf '%s\\n' '@EXPLICIT' " + " ".join(shlex.quote('file://' + path) for path in package_files) + " > " + shlex.quote(explicit),
              "/opt/miniconda3/bin/conda create --offline --yes --prefix " + shlex.quote(prefix) + " --file " + shlex.quote(explicit)]
    return lines


def python_version_from_recipe(script):
    # Match the Conda package named exactly ``python``; package names such as
    # ``meson-python`` must never be interpreted as interpreter constraints.
    values = re.findall(
        r"(?<![A-Za-z0-9_.-])python\s*=\s*(\d+\.\d+)(?:\.\*)?(?![A-Za-z0-9_.-])",
        "\n".join(script))
    if not values:
        raise RuntimeError("Conda recipe has no Python identity")
    return values[-1]

def build_limits(env=None):
    """Use all four preparation vCPUs while keeping builders bounded."""
    result = dict(os.environ if env is None else env)
    result.pop("GPT_TRACE_NATIVE_ROUND", None)
    workers = max(1, min(4, os.cpu_count() or 1))
    # Exact lock reconstruction has no live solver policy. These are only
    # transport/resource limits for commands that execute build recipes.
    result.update(CONDA_REMOTE_MAX_RETRIES="10", CONDA_REMOTE_BACKOFF_FACTOR="2",
                  CONDA_REMOTE_CONNECT_TIMEOUT_SECS="30", CONDA_REMOTE_READ_TIMEOUT_SECS="180",
                  PIP_RETRIES="10", PIP_TIMEOUT="180",
                  MAKEFLAGS="-j" + str(workers),
                  CMAKE_BUILD_PARALLEL_LEVEL=str(workers),
                  MAX_JOBS=str(workers), npm_config_jobs=str(workers))
    return result


def env_inventory(prefix):
    """Record installed distributions and conda explicit URLs for provenance."""
    return {"conda_explicit": run(str(CONDA), "list", "--prefix", str(prefix), "--explicit").decode(),
            "pip_freeze": run(str(prefix / "bin/python"), "-m", "pip", "freeze", "--all").decode()}


def stored_env_prefix(item):
    prefix = Path("/opt/miniconda3/envs") / ("swegym_" + item["env_hash"])
    if not prefix.is_dir() or not (prefix / "bin/python").is_file():
        raise RuntimeError("required frozen environment missing; templates must be rebuilt by the operator")
    return prefix


def pristine_stored_env(item):
    prefix = stored_env_prefix(item)
    expected = json.loads((ROOT / "environments" / (item["env_hash"] + ".json")).read_text())
    if env_inventory(prefix) != expected:
        raise RuntimeError("stored environment provenance changed")
    return prefix


def clone_env(item, *, offline):
    stored = pristine_stored_env(item)
    prefix = Path("/opt/miniconda3/envs/testbed")
    if prefix.exists():
        run(str(CONDA), "env", "remove", "--prefix", str(prefix), "-y")
    args = [str(CONDA), "create", "--name", "testbed", "--clone", str(stored), "--yes"]
    if offline:
        args.append("--offline")
    run(*args)
    if not (prefix / "bin/python").is_file():
        raise RuntimeError("Conda did not materialize testbed")
    _private_os_tools()['install_private_activation'](prefix, _environment_native_scope(item['env_hash']))
    return prefix


def recovery_env_prefix(item):
    # Recovery is valid only for the real upstream testbed clone.
    return Path("/opt/miniconda3/envs/testbed")


def _distribution_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pip_versions(prefix):
    return {_distribution_name(entry["name"]): entry["version"]
            for entry in json.loads(run(str(prefix / "bin/python"), "-m", "pip",
                                        "list", "--format=json").decode())}


def repo_name(repo):
    return repo.replace("/", "_")


def source_tools():
    if "_sources" in globals():
        return globals()["_sources"]
    if __package__:
        from . import task_sources
        return task_sources
    return types.SimpleNamespace(**runpy.run_path(str(ROOT / "task_sources.py")))


def clean_checkout(item, artifact, destination):
    destination = Path(destination)
    if destination.is_symlink():
        raise RuntimeError("unsafe checkout destination")
    if destination.exists():
        shutil.rmtree(destination)
    tools = source_tools()
    with _template_operation("extract-source"):
        tools.extract(artifact["path"], destination, sha256=artifact["sha256"], size=artifact["size"])
    with _template_operation("verify-source"):
        tools.validate_checkout(destination, item["base_commit"])


def setup_commands(item, destination, prefix):
    """Adapt official setup semantics to an already-validated pinned checkout."""
    commands=[]
    saw={"clone":False,"chmod":False,"cd":False,"reset":False,"remote":False}
    for line in item["repo_script_list"]:
        try:tokens=shlex.split(line,posix=True)
        except ValueError as exc:raise RuntimeError("unparseable pinned repo setup command") from exc
        # The source artifact already materializes the exact base commit at cwd.
        if (len(tokens)>=5 and tokens[:4]==["git","clone","-o","origin"]
                and tokens[-1]=="/testbed"):
            saw["clone"]=True;continue
        if tokens==["chmod","-R","777","/testbed"]:
            saw["chmod"]=True;continue
        if tokens==["cd","/testbed"]:
            saw["cd"]=True;continue
        if tokens==["git","reset","--hard",item["base_commit"]]:
            saw["reset"]=True;continue
        if tokens==["git","remote","remove","origin"]:
            saw["remote"]=True;continue

        if "apt-get" in tokens:
            # Suppress only the explicit blanket upgrade against the immutable
            # golden. Explicit installs remain in the official command stream.
            for index in range(len(tokens)-7):
                if tokens[index:index+8]==["apt-get","-y","update","&&","apt-get","-y","upgrade","&&"]:
                    del tokens[index+5:index+8]
                    line=shlex.join(tokens)
                    break
        commands.append(line)
    if not all(saw.values()):
        missing=','.join(sorted(key for key,value in saw.items() if not value))
        raise RuntimeError("pinned upstream checkout prelude changed: "+missing)

    # pipx/PDM are permanent build-time tools. Make repeated official install
    # requests idempotent; interpreter compatibility is proven by the golden.
    adapted=[]
    for line in commands:
        if line.startswith("pipx install pdm"):
            system_python=shutil.which("python3")
            if system_python is None:
                raise RuntimeError("golden system Python executable is unavailable")
            line=("test -x /root/.local/bin/pdm || pipx install pdm --python "
                  +shlex.quote(system_python))
        adapted.append(line)
    adapted.append("git remote | xargs -r -n1 git remote remove")
    adapted.append("test \"$(git rev-parse HEAD)\" = " + shlex.quote(item["base_commit"]))
    adapted.append("test \"$CONDA_PREFIX\" = " + shlex.quote(str(prefix)))
    return adapted


def seed_pool_vcs(item):
    """Use only host-fetched, SHA-pinned Git mirrors during task warm-up."""
    index = TASK_INPUT_ROOT / "vcs-index.json"
    if not index.is_file() or index.is_symlink():
        raise RuntimeError('host-fetched task VCS index was not staged')
    rows = json.loads(index.read_text())
    if not isinstance(rows, list):
        raise RuntimeError('invalid host-fetched VCS index')
    root = ROOT / 'caches/git'
    root.mkdir(parents=True, exist_ok=True)
    mappings = []
    for record in rows:
        if set(record) != {'url', 'commit', 'archive'}:
            raise RuntimeError('invalid staged VCS record')
        url = record['url']
        commit = record['commit']
        relative = record['archive']
        if (not url.startswith('https://github.com/') or
                not re.fullmatch(r'[a-f0-9]{40}', commit) or
                not re.fullmatch(r'[0-9a-f]{64}\.git', relative)):
            raise RuntimeError('untrusted staged VCS identity')
        source = (TASK_INPUT_ROOT / "vcs") / relative
        if source.is_symlink() or not source.is_dir():
            raise RuntimeError('missing staged Git mirror')
        if run('git','--git-dir',str(source),'cat-file','-t',commit).decode().strip() != 'commit':
            raise RuntimeError('staged Git mirror lacks exact commit')
        key = hashlib.sha256((url + '@' + commit).encode()).hexdigest()
        target = root / (key + '.git')
        if not target.exists():
            shutil.copytree(source, target, symlinks=False)
        if run('git','--git-dir',str(target),'cat-file','-t',commit).decode().strip() != 'commit':
            raise RuntimeError('copied Git mirror differs')
        run('git','--git-dir',str(target),'update-ref','refs/heads/frozen',commit)
        run('git','--git-dir',str(target),'symbolic-ref','HEAD','refs/heads/frozen')
        # Rewrite only a fully qualified repository URL. The sandbox can never
        # contact GitHub from warm or replay, even if a recipe makes a mistake.
        for variant in sorted({url, url.removesuffix('.git'), url.removesuffix('.git') + '.git'}):
            mappings.append(("url.file://" + str(target) + ".insteadOf", variant))
    config = ROOT / "attempt-vcs.gitconfig"
    with tempfile.TemporaryDirectory(prefix=".vcs-config-", dir=ROOT) as directory:
        staged = Path(directory) / config.name
        staged.write_text('[protocol "file"]\n\tallow = always\n')
        for key, variant in mappings:
            run("git", "config", "--file", str(staged), "--add", key, variant)
        os.replace(staged, config)
    os.environ["GIT_CONFIG_GLOBAL"] = str(config)


def seed_pool_npm(*, cleanup=True):
    """Load the authoritative URL-to-integrity tarballs into npm's cacache."""
    manifest = ROOT / 'npm-pool.json'
    if not manifest.exists():
        raise RuntimeError('host-fetched npm dependency manifest missing')
    rows = json.loads(manifest.read_text())
    if not isinstance(rows, list):
        raise RuntimeError('invalid npm pool manifest')
    if not rows:
        return
    script = r'''
const fs = require('fs');
const path = require('path');
const cacache = require('cacache');
const root = process.argv[1];
const entries = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const crypto = require('crypto');
const byDigest = new Map();
for (const entry of entries) {
  if (!byDigest.has(entry.sha256)) byDigest.set(entry.sha256, []);
  byDigest.get(entry.sha256).push(entry.url);
}
(async () => {
  for (const [sha, urls] of byDigest) {
    const data = fs.readFileSync(path.join(root, sha));
    if (crypto.createHash('sha256').update(data).digest('hex') !== sha)
      throw Error('npm pool integrity mismatch');
    for (const url of urls)
      await cacache.put(path.join(process.argv[3], '_cacache'), url, data);
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
'''
    folder = ROOT / 'npm-artifacts'
    if not folder.is_dir() or folder.is_symlink():
        raise RuntimeError('host-fetched npm artifacts missing')
    run('node', '-e', script, str(folder), str(manifest), str(ROOT / 'caches/npm'))
    if cleanup:
        shutil.rmtree(folder)

def _private_os_tools():
    return runpy.run_path(str(Path(__file__).with_name('os_packages.py')))


def _environment_native_scope(env_hash):
    return _private_os_tools()['native_scope']('environment', env_hash)


def install_recipe_wheelhouse():
    source = TASK_INPUT_ROOT / 'pip-index'
    manifest = TASK_INPUT_ROOT / 'pip-inputs.json'
    destination = ROOT / 'caches/pip-index'
    if (source.is_symlink() or not source.is_dir() or manifest.is_symlink()
            or destination.is_symlink() or not destination.is_dir() or any(destination.iterdir())):
        raise RuntimeError('invalid isolated recipe wheelhouse')
    files = _wheel_files(json.loads(manifest.read_bytes()))
    if {path.name for path in source.iterdir()} != files.keys():
        raise RuntimeError('recipe wheelhouse differs from the admitted file population')
    for filename, record in files.items():
        path = source / filename
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != record['size']
                or stream_digest(path) != record['sha256']):
            raise RuntimeError('recipe archive differs from its admitted bytes: ' + filename)
    destination.rmdir()
    os.rename(source, destination)


def runtime_environment(item, *, offline):
    env = _private_os_tools()['private_library_environment'](
        _environment_native_scope(item['env_hash']), build_limits(),
        prefix=CONDA.parent.parent/'envs'/'testbed')
    shared = None if offline else _shared_warm_cache()
    if shared is not None:
        prime_shared_pip_cache(item)
        pip_cache = shared / "pip-contexts" / os.environ["GPT_TRACE_WHEEL_BUILD_CONTEXT"]
    else:
        pip_cache = ROOT / "caches/pip"
    pip_cache.mkdir(parents=True, exist_ok=True)
    env.update(HOME="/root", PIP_CACHE_DIR=str(pip_cache),
               npm_config_cache=str(ROOT / "caches/npm"), PDM_CACHE_DIR=str(ROOT / "caches/pdm"),
               PIPX_HOME=str(ROOT / "caches/pipx"), PIPX_BIN_DIR="/root/.local/bin",
               npm_config_prefix=str(ROOT / "caches/npm-global"))
    env["PATH"] = str(ROOT / "offline-bin") + ":" + str(ROOT / "caches/npm-global/bin") + ":" + env["PATH"]
    shared_wheelhouse = ROOT / "caches/pip-index"
    # A pool-backed warm-up is network-disabled just like normal replay.
    if offline or shared_wheelhouse.is_dir():
        links = [str(shared_wheelhouse), str(ROOT / "wheelhouse" / item["instance_id"])]
        env.update(PIP_NO_INDEX="1", PIP_FIND_LINKS=" ".join(links),
                   npm_config_offline="true", PDM_NO_UPDATE_CHECK="1")
    return env


def relocate_checkout(commands, destination):
    # Replace the repository root, never the Conda environment's /testbed suffix.
    pattern = r"(?<![A-Za-z0-9_./-])/testbed(?=/|[^A-Za-z0-9_.-]|$)"
    return [re.sub(pattern, lambda _: str(destination), line) for line in commands]


def prepare(item, *, artifact, offline=True, destination="/testbed", log=None, wheel_capture=None):
    prefix_name = "replay" if offline else "warm"
    _timed(item, prefix_name + "_clean_checkout",
           lambda: clean_checkout(item, artifact, destination))
    if offline:
        if any(line.startswith("pipx install pdm") for line in item["repo_script_list"]) and not Path("/root/.local/bin/pdm").is_file():
            raise RuntimeError("frozen PDM tool is missing; runtime cannot install it")
        configure_vcs_cache(item)
    prefix = _timed(item, prefix_name + "_clone_env",
                    lambda: clone_env(item, offline=offline))
    commands = setup_commands(item, destination, prefix)
    if not offline:
        commands = _with_compiler_cache(commands, prefix)
    if destination != "/testbed":
        commands = relocate_checkout(commands, destination)
    pool_backed = (ROOT / "caches/pip-index").is_dir()
    with _capture_pip_installations(prefix, wheel_capture, runtime_environment(item, offline=offline)) as env:
        _timed(item, prefix_name + "_repo_setup",
               lambda: _native_recipe(item, prefix, lambda: shell(commands, cwd=destination,
                             env=env, offline=offline or pool_backed, log=log), log))
    if offline:
        expected = json.loads((ROOT / "task-provenance" / (item["instance_id"] + ".setup.json")).read_text())
        if env_inventory(prefix) != expected:
            raise RuntimeError("offline official setup differs from the frozen build-time package inventory")
    verify_os_packages()
    run("git", "-C", str(destination), "reset", "--hard", item["base_commit"])
    return prefix


def candidate_patch(repo, base, output):
    """Capture tracked, deleted, untracked and binary changes without real index writes."""
    repo, output = Path(repo), Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="swegym-index-")
    os.close(fd)
    Path(name).unlink()  # git read-tree creates the temporary index.
    env = {**os.environ, "GIT_INDEX_FILE": name}
    try:
        run("git", "read-tree", base, cwd=repo, env=env)
        run("git", "add", "-A", "--", ".", cwd=repo, env=env)
        patch = run("git", "diff", "--cached", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", base, "--", cwd=repo, env=env)
        with output.open("wb") as stream:
            stream.write(patch)
            stream.flush()
            os.fsync(stream.fileno())
        return {"sha256": hashlib.sha256(patch).hexdigest(), "size": len(patch)}
    finally:
        Path(name).unlink(missing_ok=True)
        Path(name + ".lock").unlink(missing_ok=True)


def apply_candidate(candidate, destination, *, sha256=None, size=None):
    candidate = Path(candidate)
    if candidate.is_symlink() or not candidate.is_file() or (size is not None and candidate.stat().st_size != size) or (sha256 is not None and source_tools().digest(candidate) != sha256):
        raise RuntimeError("persisted candidate patch integrity mismatch")
    if Path(candidate).stat().st_size:
        run("git", "apply", "--check", "--binary", str(candidate), cwd=destination)
        run("git", "apply", "--binary", str(candidate), cwd=destination)


def verify_candidate(item, candidate, artifact, destination):
    clean_checkout(item, artifact, destination)
    apply_candidate(candidate, destination)


def evaluation_setup(item, prefix, commands, folder, *, destination="/testbed", wheel_capture):
    if wheel_capture is None or Path(wheel_capture).is_symlink() or not Path(wheel_capture).is_dir():
        raise RuntimeError('missing offline setup installation capture')
    with _capture_pip_installations(prefix, wheel_capture, runtime_environment(item, offline=True),
                                    phase='eval_setup') as env:
        _timed(item, "replay_eval_setup",
               lambda: shell(commands, cwd=destination, env=env,
                             offline=True, log=folder / "eval-setup.log"))
    _verify_replayed_wheels(item, prefix, wheel_capture)
    expected = json.loads((ROOT / "task-provenance" / (item["instance_id"] + ".json")).read_text())
    if env_inventory(prefix) != expected:
        raise RuntimeError("clean evaluator setup differs from frozen package inventory")
    if run("git", "-C", str(destination), "rev-parse", "HEAD").decode().strip() != item["base_commit"]:
        raise RuntimeError("setup changed the base HEAD")
    run("git", "-C", str(destination), "reset", "--hard", item["base_commit"])
    verify_os_packages()


def prepare_evaluator_repository(item, artifact, folder, *, destination="/testbed"):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    capture = folder / 'installed-wheel-capture'
    _require_fresh_capture(capture)
    return prepare(item, artifact=artifact, log=folder / "setup.log", destination=destination,
                   wheel_capture=capture)


def _complete_evaluator_setup(item, artifact, setup, folder, prefix, *, destination):
    folder = Path(folder)
    capture = folder / 'installed-wheel-capture'
    if capture.is_symlink() or not capture.is_dir():
        raise RuntimeError('missing evaluator installation capture')
    evaluation_setup(item, prefix, setup, folder, destination=destination,
                     wheel_capture=capture)
    replay_native_loading(item, prefix)
    shutil.rmtree(capture)
    return {"base_commit": item["base_commit"], "env_hash": item["env_hash"], "source_sha256": artifact["sha256"]}


def finish_evaluator_setup(item, artifact, setup, folder, *, destination="/testbed"):
    return _complete_evaluator_setup(item, artifact, setup, folder, recovery_env_prefix(item),
                                     destination=destination)


def prepare_evaluator(item, artifact, setup, folder, *, destination="/testbed"):
    prefix = prepare_evaluator_repository(item, artifact, folder, destination=destination)
    return _complete_evaluator_setup(item, artifact, setup, folder, prefix, destination=destination)


def evaluate_clean(item, artifact, candidate, *, candidate_sha256, candidate_size,
                   setup, hidden, test_command, folder, test_prelude=(), destination="/testbed"):
    """Convenience sequence for the instrumented Git regression test."""
    prepare_evaluator(item, artifact, setup, folder, destination=destination)
    return grade_prepared(item, candidate, candidate_sha256=candidate_sha256, candidate_size=candidate_size,
                          hidden=hidden, test_command=test_command, folder=folder,
                          test_prelude=test_prelude, destination=destination)


def apply_grading_inputs(item, candidate, *, candidate_sha256, candidate_size, hidden, folder, destination="/testbed"):
    apply_candidate(candidate, destination, sha256=candidate_sha256, size=candidate_size)
    shell(hidden, cwd=destination, env=runtime_environment(item, offline=True), offline=True,
          log=Path(folder) / "hidden.log")


def run_native_tests(item, test_command, *, folder, test_prelude=(), destination="/testbed"):
    folder = Path(folder)
    script = '\n'.join(test_prelude) + '\nsource /opt/miniconda3/bin/activate testbed\nset +e\n' + test_command
    script += ' >' + shlex.quote(str(folder / 'tests.log')) + ' 2>&1\nstatus=$?\n'
    script += 'printf "%s\\n" "$status" >' + shlex.quote(str(folder / 'tests.exit')) + '\nexit 0\n'
    shell([script], cwd=destination, env=runtime_environment(item, offline=True),
          offline=True, log=folder / "test-launch.log")
    status = int((folder / "tests.exit").read_text())
    if status < 0 or status in (126, 127) or status >= 128:
        raise RuntimeError("native test process failed to execute")
    return {"test_exit_status": status}


def grade_prepared(item, candidate, *, candidate_sha256, candidate_size, hidden,
                   test_command, folder, test_prelude=(), destination="/testbed"):
    apply_grading_inputs(item, candidate, candidate_sha256=candidate_sha256, candidate_size=candidate_size,
                         hidden=hidden, folder=folder, destination=destination)
    return run_native_tests(item, test_command, folder=folder, test_prelude=test_prelude, destination=destination)


def _reset_task_warm_outputs(item):
    instance = item["instance_id"]
    wheelhouse = ROOT / "wheelhouse" / instance
    if wheelhouse.is_symlink():
        raise RuntimeError("untrusted task wheelhouse")
    if wheelhouse.exists():
        shutil.rmtree(wheelhouse)
    for suffix in (".setup.json", ".json", ".vcs.json", ".wheel-provenance.json", ".native-loading.json"):
        path = ROOT / "task-provenance" / (instance + suffix)
        if path.is_symlink():
            raise RuntimeError("untrusted task provenance path")
        path.unlink(missing_ok=True)
    (Path("/opt/swe-gym-task") / "warm-state.json").unlink(missing_ok=True)


def _validate_vcs_provenance(item):
    path = ROOT / "task-provenance" / (item["instance_id"] + ".vcs.json")
    if path.is_symlink() or not path.is_file():
        return False
    try:
        records = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    if not isinstance(records, list):
        return False
    for record in records:
        if (not isinstance(record, dict) or set(record) != {"url", "mirror", "commit"} or
                not isinstance(record["url"], str) or not record["url"].startswith("https://") or
                re.fullmatch(r"[0-9a-f]{40}", str(record["commit"])) is None):
            return False
        mirror = Path(record["mirror"])
        expected_root = ROOT / "caches/git"
        if (not mirror.is_absolute() or not mirror.is_relative_to(expected_root) or
                mirror.is_symlink() or not mirror.is_dir()):
            return False
        try:
            if run("git", "--git-dir", str(mirror), "rev-parse", "HEAD").decode().strip() != record["commit"]:
                return False
        except (OSError, subprocess.SubprocessError):
            return False
    return True


def _compatible_warm_state(path, item):
    """Accept historical schema-2 state with exactly one obsolete extra field.

    Never infer compatibility from the metadata alone: warm_task_ready validates
    installed package inventory, Git commit, VCS provenance and frozen OS state.
    """
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    expected = {"schema": TASK_RUNTIME_SCHEMA,
                "instance_id": item["instance_id"], "repo": item["repo"],
                "base_commit": item["base_commit"], "env_hash": item["env_hash"]}
    if data == expected:
        return True
    if data.keys() == expected.keys() | {"runtime_fingerprint"}:
        return {key: data[key] for key in expected} == expected and isinstance(data["runtime_fingerprint"], str)
    return False


def warm_task_ready(item):
    """Deep proof used to salvage a warm scratch that failed after expensive setup."""
    instance = item["instance_id"]
    prefix = recovery_env_prefix(item)
    state_path = Path("/opt/swe-gym-task/warm-state.json")
    setup_record = ROOT / "task-provenance" / (instance + ".setup.json")
    final_record = ROOT / "task-provenance" / (instance + ".json")
    wheelhouse = ROOT / "wheelhouse" / instance
    try:
        if (not prefix.is_dir() or not (prefix / "bin/python").is_file() or
                state_path.is_symlink() or not state_path.is_file() or
                not _compatible_warm_state(state_path, item) or
                setup_record.is_symlink() or final_record.is_symlink() or
                not setup_record.is_file() or not final_record.is_file() or
                wheelhouse.is_symlink() or not wheelhouse.is_dir()):
            return False
        setup_inventory = json.loads(setup_record.read_text())
        final_inventory = json.loads(final_record.read_text())
        if not isinstance(setup_inventory, dict) or not isinstance(final_inventory, dict):
            return False
        if env_inventory(prefix) != final_inventory:
            return False
        if run("git", "-C", "/testbed", "rev-parse", "HEAD").decode().strip() != item["base_commit"]:
            return False
        if not _validate_vcs_provenance(item):
            return False
        _verify_frozen_wheel_payloads(item, prefix)
        incoming = TASK_INPUT_ROOT / 'native-loading.json'
        if (incoming.is_symlink() or not incoming.is_file()
                or json.loads(incoming.read_bytes()) != json.loads(_native_loading_plan_path(item).read_bytes())):
            return False
        _check_native_loading_ready(item, prefix)
        pool = ROOT / "caches/wheels"
        if pool.is_symlink() or not pool.is_dir():
            return False
        pool_inodes = set()
        for stored in pool.iterdir():
            if stored.is_symlink() or not stored.is_file():
                return False
            info = stored.stat()
            pool_inodes.add((info.st_dev, info.st_ino, info.st_size))
        for path in wheelhouse.iterdir():
            if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
                return False
            # warm_task() hardlinks every captured distribution into caches/wheels.
            # Inode identity is enough for recovery; export_setup_cache hashes each
            # object afterwards and the offline replay is the final correctness proof.
            info = path.stat()
            if (info.st_dev, info.st_ino, info.st_size) not in pool_inodes:
                return False
        verify_os_packages()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False
    return True


def _write_warm_state(item):
    path = Path("/opt/swe-gym-task/warm-state.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": TASK_RUNTIME_SCHEMA,
                                "instance_id": item["instance_id"],
                                "repo": item["repo"], "base_commit": item["base_commit"],
                                "env_hash": item["env_hash"]}, sort_keys=True))
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


def _capture_wheel_manifest(folder):
    wheels = {}
    for path in sorted(folder.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
            raise RuntimeError("unexpected non-wheel capture artifact: " + path.name)
        wheels[path.name] = {"sha256": stream_digest(path), "size": path.stat().st_size}
    if not wheels:
        raise RuntimeError("Pip wheel capture produced no wheels")
    return _wheel_files(wheels)


def _capture_cache_key(context, requirement_sha, inventory, env):
    if not re.fullmatch(r"[a-f0-9]{64}", context):
        raise RuntimeError("invalid wheel capture context")
    identity = {"context": context, "requirements_sha256": requirement_sha,
                "inventory": inventory,
                "environment_sha256": hashlib.sha256(json.dumps(env, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest(),
                "command": ["activated-target", "pip", "wheel", "--no-deps", "--no-index"]}
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _capture_cache_identity(context, requirements, inventory, env):
    return _capture_cache_key(context, stream_digest(requirements), inventory, env)


def _verified_capture_object(path, record):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size != record["size"]
            or stream_digest(path) != record["sha256"]):
        raise RuntimeError("shared wheel object differs: " + str(path))


def _capture_object_path(objects, filename, record):
    # Official wheels are already materialized from the authenticated pool.
    official = ROOT / "caches/pip-index" / filename
    if official.is_file() and not official.is_symlink() and official.stat().st_size == record["size"]:
        if stream_digest(official) == record["sha256"]:
            return official
    return objects / record["sha256"]


def _capture_requirements(lines):
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name
    result = {}
    for line in lines:
        if not line or line != line.strip() or line.startswith('-'):
            raise RuntimeError('invalid individual wheel capture requirement')
        requirement = Requirement(line)
        name = canonicalize_name(requirement.name)
        specs = list(requirement.specifier)
        if (name in result or requirement.extras or requirement.marker is not None
                or (requirement.url is None and (len(specs) != 1 or specs[0].operator != '==' or '*' in specs[0].version))
                or (requirement.url is not None and (not requirement.url.startswith('git+https://')
                    or not re.search(r'@[a-f0-9]{40}(?:#|$)', requirement.url)))):
            raise RuntimeError('wheel capture requires unique exact distributions: ' + line)
        result[name] = (line, requirement)
    if not result:
        raise RuntimeError('empty wheel capture requirements')
    return result


def _capture_wheel_name(filename, requirements):
    from packaging.utils import parse_wheel_filename
    name, version, _, _ = parse_wheel_filename(filename)
    if name not in requirements:
        raise RuntimeError('unrequested wheel from capture: ' + filename)
    requirement = requirements[name][1]
    if requirement.url is None and not requirement.specifier.contains(version, prereleases=True):
        raise RuntimeError('captured wheel version differs from exact requirement: ' + filename)
    return name


def _validate_captured_wheel(path, requirements, *, filename=None):
    import base64
    import csv
    import io
    import zipfile
    from email.parser import BytesParser
    from packaging.utils import canonicalize_name, parse_wheel_filename
    from packaging.version import Version
    from pathlib import PurePosixPath
    filename = path.name if filename is None else filename
    name = _capture_wheel_name(filename, requirements)
    _, version, _, _ = parse_wheel_filename(filename)
    with zipfile.ZipFile(path) as archive:
        members = archive.namelist()
        if len(members) != len(set(members)):
            raise RuntimeError('duplicate wheel archive entries: ' + filename)
        for entry in members:
            if (not entry or PurePosixPath(entry).is_absolute() or '..' in PurePosixPath(entry).parts
                    or '\\' in entry or PurePosixPath(entry).as_posix() != entry.rstrip('/')):
                raise RuntimeError('unsafe wheel archive entry: ' + entry)
        metadata = [entry for entry in members if entry.count('/') == 1 and entry.endswith('.dist-info/METADATA')]
        if len(metadata) != 1:
            raise RuntimeError('captured wheel has no unique metadata: ' + filename)
        directory = metadata[0].rsplit('/', 1)[0]
        record_name = directory + '/RECORD'
        if not {directory + '/WHEEL', record_name} <= set(members):
            raise RuntimeError('captured wheel is incomplete: ' + filename)
        record = {}
        with archive.open(record_name) as raw:
            for row in csv.reader(io.TextIOWrapper(raw, encoding='utf-8', newline='')):
                if len(row) != 3 or row[0] in record:
                    raise RuntimeError('invalid wheel RECORD: ' + filename)
                record[row[0]] = row[1:]
        signatures = {record_name + '.jws', record_name + '.p7s'}
        files = {entry for entry in members if not archive.getinfo(entry).is_dir()}
        if (set(record) != files - signatures or record[record_name][0]
                or record[record_name][1] not in ('', str(archive.getinfo(record_name).file_size))):
            raise RuntimeError('wheel RECORD does not cover exact archive contents: ' + filename)
        for entry in sorted(files - {record_name}):
            if entry in signatures:
                with archive.open(entry) as stream:
                    while stream.read(1048576):
                        pass
                continue
            hash_field, size_field = record[entry]
            algorithm, separator, expected = hash_field.partition('=')
            if not separator or algorithm not in hashlib.algorithms_guaranteed or not size_field.isdecimal():
                raise RuntimeError('invalid wheel RECORD digest or size: ' + entry)
            digest = hashlib.new(algorithm)
            if digest.digest_size < 32:
                raise RuntimeError('weak or variable-length wheel RECORD digest: ' + entry)
            size = 0
            with archive.open(entry) as stream:
                for block in iter(lambda: stream.read(1048576), b''):
                    size += len(block)
                    digest.update(block)
            if (size != int(size_field) or base64.urlsafe_b64encode(digest.digest()).decode().rstrip('=') != expected):
                raise RuntimeError('wheel RECORD content differs: ' + entry)
        row = BytesParser().parsebytes(archive.read(metadata[0]))
        if canonicalize_name(row['Name']) != name or Version(row['Version']) != version:
            raise RuntimeError('captured wheel metadata differs from filename: ' + filename)
    return name


def _activated_capture_environment(prefix, env, *, shared):
    prefix = Path(prefix)
    activation = (str(CONDA), 'run', '--prefix', str(prefix), '--no-capture-output')
    compiler_cache = () if shared is None else ('/bin/bash', '-c',
        'set -e; ' + _compiler_cache_shell(prefix) + '; exec "$@"', 'compiler-cache')
    with tempfile.TemporaryDirectory(prefix='wheel-activation-') as raw:
        output = Path(raw) / 'environment.json'
        code = ('import json,os,sys; from pathlib import Path; '
                'Path(sys.argv[1]).write_text(json.dumps({"prefix":sys.prefix,"env":dict(os.environ)}))')
        run(*activation, *compiler_cache, str(prefix / 'bin/python'), '-I', '-c', code, str(output), env=env)
        payload = json.loads(output.read_bytes())
    activated = payload['env']
    if not isinstance(activated, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in activated.items()):
        raise RuntimeError('invalid activated wheel capture environment')
    if (Path(payload['prefix']).resolve(strict=True) != prefix.resolve(strict=True)
            or Path(activated['CONDA_PREFIX']).resolve(strict=True) != prefix.resolve(strict=True)):
        raise RuntimeError('wheel capture activation differs from the target prefix')
    return activated


def _capture_missing_install_artifacts(prefix, requirements_file, wheelhouse, env):
    command = (str(Path(prefix) / 'bin/python'), '-m', 'pip', 'wheel', '--no-deps', '--no-index',
               '--wheel-dir', str(wheelhouse), '--requirement', str(requirements_file))
    run(*command, env=env, elementary=True)


def _publish_capture_object(objects, filename, record, source):
    target = _capture_object_path(objects, filename, record)
    if target.exists() or target.is_symlink():
        _verified_capture_object(target, record)
        return
    # The Pip cache is mutable. Publish only a verified independent CAS inode.
    with _template_operation('publish-native-wheel'):
        with tempfile.NamedTemporaryFile(dir=objects, prefix='.incoming-wheel-', delete=False) as dst:
            temporary = Path(dst.name)
            try:
                with source.open('rb') as src:
                    shutil.copyfileobj(src, dst)
                dst.flush()
                os.fsync(dst.fileno())
                _verified_capture_object(temporary, record)
                os.link(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
        fd = os.open(objects, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)



_PIP_INSTALL_CAPTURE = r'''import base64, csv, hashlib, importlib.abc, importlib.machinery, inspect, json, os, re, sys, tempfile, zipfile
from pathlib import Path


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
    return value.hexdigest()


def publish(directory, value):
    path = directory / (value['name'] + '.json')
    fd, temporary = tempfile.mkstemp(dir=str(directory), prefix='.receipt-')
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(path))
        descriptor = os.open(str(directory), os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def inside(path, prefix):
    return os.path.commonpath([os.path.realpath(str(path)), str(prefix)]) == str(prefix)


def capture(arguments, directory, prefix):
    from email.parser import BytesParser
    from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
    path = Path(arguments['wheel_path'])
    scheme = arguments['scheme']
    if not all(inside(getattr(scheme, key), prefix) for key in ('purelib', 'platlib')):
        return
    if not inside(scheme.scripts, prefix):
        raise RuntimeError('installed wheel script scheme is outside target prefix')
    name, version, _, _ = parse_wheel_filename(path.name)
    if name != canonicalize_name(arguments['name']):
        raise RuntimeError('installed wheel name differs from Pip request')
    with zipfile.ZipFile(str(path)) as archive:
        metadata = [entry for entry in archive.namelist()
                    if entry.count('/') == 1 and entry.endswith('.dist-info/WHEEL')]
        if len(metadata) != 1:
            raise RuntimeError('installed wheel metadata is ambiguous')
        raw = BytesParser().parsebytes(archive.read(metadata[0]))
        pure = raw.get('Root-Is-Purelib', '').lower()
        if pure not in ('true', 'false'):
            raise RuntimeError('installed wheel has invalid installation scheme')
        root = Path(scheme.purelib if pure == 'true' else scheme.platlib)
        info = root / metadata[0].rsplit('/', 1)[0]
    record = info / 'RECORD'
    if not inside(record, prefix) or record.is_symlink() or not record.is_file():
        raise RuntimeError('installed wheel has no target RECORD')
    direct = info / 'direct_url.json'
    origin = json.loads(direct.read_bytes()) if direct.is_file() else None
    objects = directory / 'objects'
    receipts = directory / 'receipts'
    for folder in (objects, receipts):
        if folder.is_symlink():
            raise RuntimeError('unsafe wheel capture store')
        folder.mkdir(exist_ok=True)
    value = hashlib.sha256()
    fd, temporary = tempfile.mkstemp(dir=str(objects), prefix='.wheel-')
    size = 0
    try:
        with os.fdopen(fd, 'wb') as output, path.open('rb') as source:
            for block in iter(lambda: source.read(1048576), b''):
                value.update(block)
                output.write(block)
                size += len(block)
            output.flush()
            os.fsync(output.fileno())
        sha = value.hexdigest()
        target = objects / sha
        try:
            os.link(temporary, str(target))
        except FileExistsError:
            if target.is_symlink() or target.stat().st_size != size or digest(target) != sha:
                raise RuntimeError('installed wheel capture object differs')
        descriptor = os.open(str(objects), os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        publish(receipts, {'name': name, 'version': str(version), 'filename': path.name,
                           'sha256': sha, 'size': size, 'origin': origin,
                           'record': os.path.relpath(str(record), str(prefix)),
                           'record_sha256': digest(record),
                           'scripts': os.path.relpath(str(scheme.scripts), str(prefix)),
                           'transformations': []})
    finally:
        os.unlink(temporary)


def script_state(path, algorithm, prefix):
    if path.is_symlink() or not path.is_file() or not inside(path, prefix):
        raise RuntimeError('unsafe installed entry-point script: ' + str(path))
    value = hashlib.new(algorithm)
    if algorithm not in hashlib.algorithms_guaranteed or value.digest_size < 32:
        raise RuntimeError('invalid installed entry-point digest algorithm')
    size = 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
            size += len(block)
    return {'signature': algorithm + '=' + base64.urlsafe_b64encode(value.digest()).decode().rstrip('='),
            'size': size}


def recorded_scripts(row, prefix):
    record = prefix / row['record']
    scripts = prefix / row['scripts']
    if (not inside(record, prefix) or record.is_symlink() or not record.is_file() or
            digest(record) != row['record_sha256'] or not inside(scripts, prefix) or
            scripts.is_symlink() or not scripts.is_dir()):
        raise RuntimeError('installed entry-point provenance differs: ' + row['name'])
    result = {}
    with record.open(encoding='utf-8', newline='') as stream:
        for relative, signature, size in csv.reader(stream):
            raw = record.parent.parent / relative
            target = Path(os.path.abspath(str(raw)))
            if target.parent != scripts:
                continue
            if raw.resolve() != target.resolve() or target in result:
                raise RuntimeError('ambiguous installed script ownership: ' + str(target))
            result[target] = (signature, size)
    return record, scripts, result


def generator_identity(module, writer, prefix):
    from importlib.metadata import distribution
    dist = distribution('setuptools')
    files = {}
    for name in sorted({module.__name__, writer.__module__}):
        source = Path(sys.modules[name].__file__)
        if not inside(source, prefix) or not source.is_file() or source.is_symlink():
            raise RuntimeError('entry-point generator is outside the target installation')
        files[name] = digest(source)
    return {'distribution': 'setuptools', 'version': dist.version,
            'writer': writer.__module__ + '.' + writer.__qualname__, 'files': files}


def observe_wrapper_scripts(module, directory, prefix):
    # New Setuptools releases no longer implement the legacy installer.
    # No transformation is admitted unless the actual writer boundary exists.
    command = module.easy_install
    original = getattr(command, 'install_wrapper_scripts', None)
    if original is None:
        return
    if not callable(original) or not callable(command.write_script):
        raise RuntimeError('Setuptools script installer capture API differs')

    def install_wrapper_scripts(self, dist):
        from pip._vendor.packaging.utils import canonicalize_name
        from pip._vendor.packaging.version import Version
        name = canonicalize_name(dist.project_name)
        receipt = directory / 'receipts' / (name + '.json')
        if receipt.is_symlink():
            raise RuntimeError('unsafe installed wheel receipt')
        if not receipt.is_file() or self.exclude_scripts or self.dry_run:
            return original(self, dist)
        row = json.loads(receipt.read_bytes())
        if row['name'] != name:
            raise RuntimeError('Setuptools distribution differs from captured installation: ' + name)
        record, scripts, recorded = recorded_scripts(row, prefix)
        writer = module.ScriptWriter.best()
        entries = {}
        for group in ('console_scripts', 'gui_scripts'):
            for script, entry in dist.get_entry_map(group).items():
                if script in entries:
                    raise RuntimeError('ambiguous generated entry-point name: ' + script)
                entries[script] = {'group': group, 'name': script, 'module': entry.module_name,
                                   'attr': '.'.join(entry.attrs), 'extras': sorted(entry.extras)}
        # Only the existing, declared entry points of this exact installed wheel
        # are eligible. An editable checkout is not the wheel's metadata owner.
        if not any((scripts / script) in recorded for script in entries):
            return original(self, dist)
        if (Version(row['version']) != Version(str(dist.version)) or
                Path(dist.egg_info).resolve() != record.parent.resolve()):
            raise RuntimeError('Setuptools entry-point owner differs from captured installation: ' + name)
        if Path(os.path.abspath(self.script_dir)) != scripts:
            raise RuntimeError('Setuptools script scheme differs from captured installation: ' + name)
        expected = {}
        for args in writer.get_args(dist):
            if len(args) != 2 or not isinstance(args[1], str) or args[0] in expected:
                raise RuntimeError('unsupported Setuptools entry-point writer output')
            expected[args[0]] = args[1]
        identity = generator_identity(module, writer, prefix)
        write = self.write_script
        old = vars(self).get('write_script')
        had_old = 'write_script' in vars(self)

        def write_script(script_name, contents, mode='t', blockers=()):
            target = scripts / script_name
            if target not in recorded:
                # This is not a transformation of a file in this wheel's RECORD.
                # It cannot provide evidence for another wheel's modified file.
                return write(script_name, contents, mode, blockers)
            if (Path(script_name).name != script_name or script_name not in entries or
                    expected.get(script_name) != contents or mode != 't' or blockers):
                raise RuntimeError('unproved Setuptools entry-point generation: ' + str(target))
            signature, size = recorded[target]
            algorithm, separator, _ = signature.partition('=')
            if not separator or not size.isdecimal():
                raise RuntimeError('unhashed entry-point script cannot be transformed: ' + str(target))
            relative = target.relative_to(prefix).as_posix()
            before = {'signature': signature, 'size': int(size)}
            for event in row['transformations']:
                if event['path'] == relative:
                    if event['before'] != before:
                        raise RuntimeError('discontinuous installed entry-point history: ' + relative)
                    before = event['after']
            if script_state(target, algorithm, prefix) != before:
                raise RuntimeError('entry-point changed before observed transformation: ' + relative)
            result = write(script_name, contents, mode, blockers)
            after = script_state(target, algorithm, prefix)
            if target.read_bytes() != contents.encode('utf-8'):
                raise RuntimeError('generated entry-point bytes differ: ' + relative)
            row['transformations'].append({'path': relative, 'before': before, 'after': after,
                'phase': os.environ['GPT_TRACE_PIP_CAPTURE_PHASE'], 'entry_point': entries[script_name],
                'generator': identity})
            publish(receipt.parent, row)
            return result

        self.write_script = write_script
        try:
            return original(self, dist)
        finally:
            if had_old:
                self.write_script = old
            else:
                del self.write_script

    install_wrapper_scripts.gpttrace_capture = True
    command.install_wrapper_scripts = install_wrapper_scripts


OBSERVED_MODULES = ('pip._internal.operations.install.wheel', 'setuptools.command.easy_install')


def observe_module(module, directory, prefix):
    if module.__name__ == OBSERVED_MODULES[1]:
        observe_wrapper_scripts(module, directory, prefix)
        return
    original = module.install_wheel
    signature = inspect.signature(original)
    if not {'name', 'wheel_path', 'scheme'} <= set(signature.parameters):
        raise RuntimeError('Pip wheel installer capture API differs')

    def install_wheel(*args, **kwargs):
        arguments = signature.bind(*args, **kwargs).arguments
        result = original(*args, **kwargs)
        capture(arguments, directory, prefix)
        return result

    install_wheel.gpttrace_capture = True
    module.install_wheel = install_wheel


class CaptureLoader:
    def __init__(self, delegate, directory, prefix):
        self.delegate, self.directory, self.prefix = delegate, directory, prefix

    def create_module(self, spec):
        return self.delegate.create_module(spec)

    def exec_module(self, module):
        self.delegate.exec_module(module)
        observe_module(module, self.directory, self.prefix)


class CaptureFinder(importlib.abc.MetaPathFinder):
    def __init__(self, directory, prefix, context):
        self.directory, self.prefix = directory, prefix
        self.gpttrace_capture_context = context

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in OBSERVED_MODULES:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if spec is None or spec.loader is None:
            raise ImportError('installation provenance capture module is unavailable: ' + fullname)
        spec.loader = CaptureLoader(spec.loader, self.directory, self.prefix)
        return spec


def enable():
    directory = Path(os.environ['GPT_TRACE_PIP_CAPTURE_DIR'])
    prefix = Path(os.environ['GPT_TRACE_PIP_CAPTURE_PREFIX']).resolve()
    if Path(sys.prefix).resolve() != prefix:
        return
    if not directory.is_dir() or directory.is_symlink():
        raise RuntimeError('invalid task wheel capture directory')
    context = (str(directory), str(prefix), os.environ['GPT_TRACE_PIP_CAPTURE_PHASE'])
    installed = [finder.gpttrace_capture_context for finder in sys.meta_path
                 if hasattr(finder, 'gpttrace_capture_context')]
    if installed:
        if installed != [context]:
            raise RuntimeError('conflicting installation provenance observers')
        return
    for name in OBSERVED_MODULES:
        if name in sys.modules:
            observe_module(sys.modules[name], directory, prefix)
    sys.meta_path.insert(0, CaptureFinder(directory, prefix, context))
'''


@contextlib.contextmanager
def _capture_pip_installations(prefix, directory, env, *, phase='repo_setup'):
    """Observe actual wheel installations and subsequent legacy script transformations."""
    if directory is None:
        yield env
        return
    if phase not in ('repo_setup', 'eval_setup'):
        raise RuntimeError('invalid installation capture phase')
    prefix, directory = Path(prefix).resolve(strict=True), Path(directory)
    if directory.is_symlink():
        raise RuntimeError('unsafe task wheel capture directory')
    directory.mkdir(parents=True, exist_ok=True)
    hook = directory / 'capture.py'
    if hook.exists() or hook.is_symlink():
        if hook.is_symlink() or hook.read_text() != _PIP_INSTALL_CAPTURE:
            raise RuntimeError('task wheel capture hook differs')
    else:
        with hook.open('x') as stream:
            stream.write(_PIP_INSTALL_CAPTURE)
    paths = json.loads(run(str(prefix / 'bin/python'), '-I', '-c',
                           'import json,sysconfig; print(json.dumps([sysconfig.get_path(k) for k in ("purelib","platlib")]))').decode())
    installed = []
    capture_env = dict(env, GPT_TRACE_PIP_CAPTURE_DIR=str(directory), GPT_TRACE_PIP_CAPTURE_PREFIX=str(prefix),
                       GPT_TRACE_PIP_CAPTURE_PHASE=phase)
    # The .pth affects only this disposable cloned prefix, and only while the
    # capture environment is present. No permanent template or evaluator is patched.
    line = ('import os,runpy; os.environ.get("GPT_TRACE_PIP_CAPTURE_DIR") and '
            'runpy.run_path(' + repr(str(hook)) + ')["enable"]()\n')
    try:
        for raw in sorted(set(paths)):
            root = Path(raw).resolve(strict=True)
            if not root.is_relative_to(prefix):
                raise RuntimeError('capture site-packages is outside the target prefix')
            path = root / ('gpttrace-capture-' + hashlib.sha256(line.encode()).hexdigest() + '.pth')
            with path.open('x') as stream:
                stream.write(line)
            installed.append(path)
        run(str(prefix / 'bin/python'), '-I', '-c',
            'from pip._internal.operations.install.wheel import install_wheel; '
            'assert getattr(install_wheel,"gpttrace_capture",False)', env=capture_env)
        yield capture_env
    finally:
        for path in installed:
            path.unlink()


def _wheel_entry_points(source):
    import configparser
    import importlib.metadata
    import zipfile
    with zipfile.ZipFile(source) as archive:
        records = [name for name in archive.namelist()
                   if name.count('/') == 1 and name.endswith('.dist-info/entry_points.txt')]
        if len(records) != 1:
            raise RuntimeError('transformed wheel has no unique entry-point metadata')
        parser = configparser.ConfigParser(interpolation=None, delimiters=('=',), strict=True)
        parser.optionxform = str
        parser.read_string(archive.read(records[0]).decode('utf-8'))
        if parser.defaults():
            raise RuntimeError('invalid wheel entry-point metadata defaults')
    entries = {}
    for group in ('console_scripts', 'gui_scripts'):
        if not parser.has_section(group):
            continue
        for name, value in parser.items(group):
            entry = importlib.metadata.EntryPoint(name=name, value=value, group=group)
            if name in entries:
                raise RuntimeError('ambiguous wheel entry-point name: ' + name)
            entries[name] = {'group': group, 'name': name, 'module': entry.module,
                             'attr': entry.attr, 'extras': sorted(entry.extras)}
    return entries


def _installed_record_rows(rows, name, source):
    """Keep the archive claim and the installer-generated bytecode claim distinct."""
    import csv
    import importlib.util
    import io
    import zipfile
    from pathlib import PurePosixPath
    groups = {}
    for index, fields in enumerate(rows, 1):
        if len(fields) != 3 or not fields[0]:
            raise RuntimeError(f'invalid installed wheel RECORD: {name}; row={index}')
        relative, signature, size = fields
        groups.setdefault(relative, []).append((signature, size))
    records = {}
    generated = {}
    archived = None
    for relative, claims in groups.items():
        if len(claims) == 1:
            records[relative] = claims[0]
            continue
        # Pip can compile a source whose cache was already shipped by the
        # wheel. Its installed RECORD then contains both the old archive hash
        # and a new unhashed cache entry. Neither row alone proves the bytes.
        if len(claims) != 2 or claims.count(('', '')) != 1:
            raise RuntimeError(f'ambiguous installed wheel RECORD: {name}: {relative}')
        hashed = next(claim for claim in claims if claim != ('', ''))
        path = PurePosixPath(relative)
        try:
            py_source = importlib.util.source_from_cache(relative)
        except ValueError as exc:
            raise RuntimeError(f'ambiguous installed wheel RECORD: {name}: {relative}') from exc
        if (path.is_absolute() or '..' in path.parts or path.as_posix() != relative or
                '\\' in relative or path.suffix != '.pyc'):
            raise RuntimeError(f'unsafe generated bytecode path: {name}: {relative}')
        if archived is None:
            with zipfile.ZipFile(source) as archive:
                entries = [entry for entry in archive.namelist()
                           if entry.count('/') == 1 and entry.endswith('.dist-info/RECORD')]
                if len(entries) != 1:
                    raise RuntimeError('missing unique archived wheel RECORD: ' + name)
                archived = {entry: (signature, size) for entry, signature, size in
                            csv.reader(io.StringIO(archive.read(entries[0]).decode('utf-8')))}
        # The wheel archive has already passed the strict archive validator.
        # Require both its exact cache claim and its independently hashed source.
        source_claim = archived.get(py_source)
        if (archived.get(relative) != hashed or not hashed[0] or not hashed[1].isdecimal() or
                source_claim is None or not source_claim[0] or not source_claim[1].isdecimal() or
                groups.get(py_source) != [source_claim]):
            raise RuntimeError(f'unproved generated bytecode RECORD: {name}: {relative}')
        records[relative] = hashed
        generated[relative] = py_source
    return records, generated


_VERIFY_GENERATED_BYTECODE = r'''import importlib.machinery, importlib.util, importlib._bootstrap_external as external
import io, json, marshal, struct, sys, types
from collections import Counter
from pathlib import Path


def identity(value):
    # Marshal representation is not canonical across interpreter processes,
    # particularly for reference flags and frozensets on older CPython.
    # Compare every code field and type-aware constant without executing it.
    kind = type(value)
    if kind is types.CodeType:
        fields = []
        for name in dir(value):
            if name.startswith('co_'):
                field = getattr(value, name)
                if not callable(field):
                    fields.append((name, identity(field)))
        return ('code', tuple(fields))
    if kind is tuple:
        return ('tuple', tuple(identity(item) for item in value))
    if kind is frozenset:
        return ('frozenset', frozenset(Counter(identity(item) for item in value).items()))
    if kind is float:
        return ('float', struct.pack('!d', value))
    if kind is complex:
        return ('complex', struct.pack('!dd', value.real, value.imag))
    if kind is slice:
        return ('slice', tuple(identity(item) for item in (value.start, value.stop, value.step)))
    if kind in (bool, int, str, bytes) or value is None or value is Ellipsis:
        return (kind.__name__, value)
    raise RuntimeError('invalid generated bytecode constant type: ' + kind.__name__)


for cache, source in json.loads(sys.argv[1]):
    cache, source = Path(cache), Path(source)
    levels = [level for level in (0, 1, 2) if Path(importlib.util.cache_from_source(
        str(source), optimization=level if level else '')) == cache]
    actual = cache.read_bytes()
    if len(levels) != 1 or len(actual) < 16 or actual[:4] != importlib.util.MAGIC_NUMBER:
        raise RuntimeError('invalid generated bytecode identity: ' + str(cache))
    flags = int.from_bytes(actual[4:8], 'little')
    loader = importlib.machinery.SourceFileLoader('<py_compile>', str(source))
    content = loader.get_data(str(source))
    code = loader.source_to_code(content, str(source), _optimize=levels[0])
    if flags == 0:
        stats = loader.path_stats(str(source))
        expected = external._code_to_timestamp_pyc(code, stats['mtime'], stats['size'])
    elif flags in (1, 3):
        expected = external._code_to_hash_pyc(code, importlib.util.source_hash(content), flags == 3)
    else:
        raise RuntimeError('invalid generated bytecode flags: ' + str(cache))
    if actual[:16] != expected[:16]:
        raise RuntimeError('generated bytecode header differs from verified source: ' + str(cache))
    stream = io.BytesIO(actual[16:])
    installed = marshal.load(stream)
    if stream.read(1) or type(installed) is not types.CodeType or identity(installed) != identity(code):
        raise RuntimeError('generated bytecode differs from verified source: ' + str(cache))
'''


def _verify_generated_bytecode(prefix, root, generated, name):
    if not generated:
        return
    pairs = []
    for cache, source in sorted(generated.items()):
        paths = [root / cache, root / source]
        if any(not path.is_file() or path.is_symlink() or
               not path.resolve(strict=True).is_relative_to(prefix) for path in paths):
            raise RuntimeError(f'unsafe generated bytecode member: {name}: {cache}')
        pairs.append(tuple(map(str, paths)))
    # Use the actual target CPython, not the host interpreter. No module is
    # imported from the wheel and no file is written by this verification.
    try:
        with _template_operation('verify-generated-bytecode'):
            run(str(prefix / 'bin/python'), '-I', '-S', '-B', '-c',
                _VERIFY_GENERATED_BYTECODE, json.dumps(pairs))
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or b'').decode(errors='replace').strip()
        raise RuntimeError(f'generated bytecode validation failed: {name}: {detail}') from exc


def _transformed_record(prefix, record_path, rows, row, source):
    """Apply only observed, continuous transformations of declared entry points."""
    import base64
    records = {}
    for relative, signature, size in rows:
        raw = record_path.parent.parent / relative
        target = Path(os.path.abspath(raw))
        if (not target.is_relative_to(prefix) or (raw != target and raw.resolve() != target.resolve()) or
                target in records):
            raise RuntimeError('unsafe or ambiguous installed wheel member: ' + relative)
        records[target] = (signature, size)
    events = row['transformations']
    if not isinstance(events, list):
        raise RuntimeError('invalid installed wheel transformation history')
    if not events:
        return records
    scripts = Path(row['scripts'])
    if scripts.is_absolute() or '..' in scripts.parts or scripts == Path('.'):
        raise RuntimeError('unsafe installed wheel script scheme')
    scripts = prefix / scripts
    if scripts.is_symlink() or not scripts.is_dir() or not scripts.resolve().is_relative_to(prefix):
        raise RuntimeError('unsafe installed wheel script directory')
    entries = _wheel_entry_points(source)
    phases = ('repo_setup', 'eval_setup')
    phase = 0
    for event in events:
        if (not isinstance(event, dict) or set(event) !=
                {'path', 'before', 'after', 'phase', 'entry_point', 'generator'}):
            raise RuntimeError('invalid installed entry-point transformation')
        relative = Path(event['path'])
        target = prefix / relative
        if (relative.is_absolute() or '..' in relative.parts or target.parent != scripts or
                target not in records or entries.get(target.name) != event['entry_point'] or
                target.name not in entries):
            raise RuntimeError('transformation is not owned by a declared wheel entry point: ' + str(relative))
        if event['phase'] not in phases or phases.index(event['phase']) < phase:
            raise RuntimeError('out-of-order installed entry-point transformation: ' + str(relative))
        phase = phases.index(event['phase'])
        generator = event['generator']
        if (not isinstance(generator, dict) or set(generator) != {'distribution', 'version', 'writer', 'files'} or
                generator['distribution'] != 'setuptools' or not isinstance(generator['version'], str) or
                not generator['version'] or not isinstance(generator['writer'], str) or
                not generator['writer'] or not isinstance(generator['files'], dict) or
                not generator['files'] or any(not isinstance(key, str) or
                    not re.fullmatch(r'[a-f0-9]{64}', str(value)) for key, value in generator['files'].items())):
            raise RuntimeError('invalid installed entry-point generator identity')
        signature, size = records[target]
        algorithm, separator, _ = signature.partition('=')
        if not separator or not size.isdecimal() or event['before'] != {'signature': signature, 'size': int(size)}:
            raise RuntimeError('discontinuous installed entry-point transformation: ' + str(relative))
        after = event['after']
        if (not isinstance(after, dict) or set(after) != {'signature', 'size'} or
                type(after['size']) is not int or after['size'] < 0 or
                not isinstance(after['signature'], str) or not after['signature'].startswith(algorithm + '=') or
                algorithm not in hashlib.algorithms_guaranteed):
            raise RuntimeError('invalid installed entry-point transformation digest')
        value = hashlib.new(algorithm)
        encoded = after['signature'].split('=', 1)[1]
        if (value.digest_size < 32 or not re.fullmatch(r'[A-Za-z0-9_-]+', encoded) or
                len(encoded) != len(base64.urlsafe_b64encode(bytes(value.digest_size)).decode().rstrip('='))):
            raise RuntimeError('invalid installed entry-point transformation digest')
        records[target] = (after['signature'], str(after['size']))
    return records


def _captured_install_wheel(prefix, directory, name, requirement, *, tags=None):
    """Re-use an exact installed wheel, including relocated wheel data and scripts."""
    if directory is None:
        return None
    directory = Path(directory)
    receipt = directory / 'receipts' / (name + '.json')
    if receipt.is_symlink():
        raise RuntimeError('unsafe installed wheel receipt')
    if not receipt.is_file():
        return None
    row = json.loads(receipt.read_bytes())
    if not re.fullmatch(r'[a-f0-9]{64}', str(row['sha256'])):
        raise RuntimeError('invalid captured wheel object identity: ' + name)
    source = directory / 'objects' / row['sha256']
    return _validate_installed_wheel_receipt(prefix, row, name, requirement, source, tags=tags)


def _validate_installed_wheel_receipt(prefix, row, name, requirement, source, *, tags=None):
    import base64
    import csv
    import urllib.parse
    from packaging.utils import parse_wheel_filename
    from packaging.version import Version
    prefix = Path(prefix).resolve(strict=True)
    filename = row['filename']
    wheel_name, version, _, wheel_tags = parse_wheel_filename(filename)
    if wheel_name != name or Version(row['version']) != version or row['name'] != name:
        raise RuntimeError('installed wheel receipt identity differs')
    if tags is not None and not {str(tag) for tag in wheel_tags} & tags:
        raise RuntimeError('installed wheel tags differ from target: ' + filename)
    if requirement.url is None:
        if not requirement.specifier.contains(version, prereleases=True):
            raise RuntimeError('installed wheel version differs from requirement: ' + filename)
    else:
        raw = urllib.parse.urlsplit(requirement.url.removeprefix('git+'))
        repository, separator, commit = raw.path.rpartition('@')
        origin = row['origin'] or {}
        actual = urllib.parse.urlsplit(origin.get('url', ''))
        subdirectory = urllib.parse.parse_qs(raw.fragment).get('subdirectory', [])
        if (not separator or (raw.scheme, raw.netloc, repository.removesuffix('.git')) !=
                (actual.scheme, actual.netloc, actual.path.removesuffix('.git')) or
                origin.get('vcs_info', {}).get('commit_id') != commit or
                subdirectory != ([origin['subdirectory']] if origin.get('subdirectory') else [])):
            raise RuntimeError('installed wheel VCS origin differs from requirement: ' + filename)
    relative = Path(row['record'])
    if relative.is_absolute() or '..' in relative.parts:
        raise RuntimeError('unsafe installed distribution RECORD path')
    record_path = prefix / relative
    if (not record_path.is_file() or record_path.is_symlink() or
            not record_path.resolve(strict=True).is_relative_to(prefix) or
            stream_digest(record_path) != row['record_sha256']):
        raise RuntimeError('installed wheel RECORD differs: ' + name + ': ' + str(relative))
    integrity = _wheel_files({filename: {'sha256': row['sha256'], 'size': row['size']}})[filename]
    _verified_capture_object(source, integrity)
    with _template_operation('validate-installed-wheel'):
        _validate_captured_wheel(source, {name: (str(requirement), requirement)}, filename=filename)
    # Preserve the original Pip RECORD. Only observed, verified script
    # transitions may replace its expected file state; every member is checked.
    with record_path.open(encoding='utf-8', newline='') as stream:
        rows = list(csv.reader(stream))
    records, generated = _installed_record_rows(rows, name, source)
    root = record_path.parent.parent
    generated_targets = {root / path for path in generated}
    for target, (signature, size) in _transformed_record(prefix, record_path,
            [(path, *fields) for path, fields in records.items()], row, source).items():
        member = name + ': ' + target.relative_to(prefix).as_posix()
        if not target.is_file() or target.is_symlink() or not target.resolve(strict=True).is_relative_to(prefix):
            raise RuntimeError('installed wheel member missing or unsafe: ' + member)
        if target in generated_targets:
            # The original archive hash was verified above; the current cache
            # is proved separately against the independently verified source.
            continue
        if not signature:
            if target.resolve() != record_path.resolve() and target.suffix != '.pyc':
                raise RuntimeError('installed wheel member has no digest: ' + member)
            continue
        algorithm, separator, expected = signature.partition('=')
        if not separator or not size.isdecimal() or algorithm not in hashlib.algorithms_guaranteed:
            raise RuntimeError('invalid installed wheel member digest: ' + member)
        actual_size = target.stat().st_size
        if actual_size != int(size):
            raise RuntimeError(f'installed wheel member size differs: {member}; expected={size}; actual={actual_size}')
        value = hashlib.new(algorithm)
        if value.digest_size < 32:
            raise RuntimeError('weak installed wheel member digest: ' + member)
        with _template_operation('verify-installed-wheel-member'), target.open('rb') as stream:
            for block in iter(lambda: stream.read(1048576), b''):
                value.update(block)
        if base64.urlsafe_b64encode(value.digest()).decode().rstrip('=') != expected:
            raise RuntimeError('installed wheel member hash differs: ' + member)
    _verify_generated_bytecode(prefix, root, generated, name)
    return filename, source, integrity


def _wheel_provenance_path(item):
    return ROOT / 'task-provenance' / (item['instance_id'] + '.wheel-provenance.json')


def _require_fresh_capture(directory):
    if directory.exists() or directory.is_symlink():
        raise RuntimeError('unexpected installation capture state; preserved: ' + str(directory))


def _read_wheel_provenance(item, *, root=None):
    path = _wheel_provenance_path(item) if root is None else (
        Path(root) / 'task-provenance' / _wheel_provenance_path(item).name)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('missing frozen installed wheel provenance')
    proof = json.loads(path.read_bytes())
    if (not isinstance(proof, dict) or set(proof) != {'schema', 'receipts'} or
            proof['schema'] != 1 or not isinstance(proof['receipts'], dict)):
        raise RuntimeError('invalid frozen installed wheel provenance')
    for name, row in proof['receipts'].items():
        if (not isinstance(name, str) or name != _distribution_name(name) or
                not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', name) or not isinstance(row, dict) or
                set(row) != {'name', 'version', 'filename', 'sha256', 'size', 'origin', 'record',
                             'record_sha256', 'scripts', 'transformations'} or row['name'] != name or
                not isinstance(row['transformations'], list)):
            raise RuntimeError('invalid frozen installed wheel receipt: ' + str(name))
    return proof['receipts']


def _bind_wheel_provenance(receipts, wheels):
    from packaging.utils import parse_wheel_filename
    from packaging.version import Version
    for name, row in receipts.items():
        filename = row['filename']
        identity = {'sha256': row['sha256'], 'size': row['size']}
        parsed_name, version, _, _ = parse_wheel_filename(filename)
        if parsed_name != name or Version(row['version']) != version or wheels.get(filename) != identity:
            raise RuntimeError('frozen installed wheel receipt differs from exported wheel manifest: ' + name)


def _target_wheel_tags(prefix, *, env=None):
    return set(json.loads(run(str(Path(prefix) / 'bin/python'), '-I', '-c',
        'import json; from pip._vendor.packaging.tags import sys_tags; '
        'print(json.dumps([str(tag) for tag in sys_tags()]))', env=env).decode()))


def _verify_frozen_wheel_payloads(item, prefix):
    from packaging.requirements import Requirement
    expected = _read_wheel_provenance(item)
    if not expected:
        return
    versions = pip_versions(prefix)
    tags = _target_wheel_tags(prefix)
    wheelhouse = ROOT / 'wheelhouse' / item['instance_id']
    for name, row in expected.items():
        if name not in versions:
            raise RuntimeError('frozen installed distribution is missing: ' + name)
        _wheel_files({row['filename']: {'sha256': row['sha256'], 'size': row['size']}})
        _validate_installed_wheel_receipt(prefix, row, name, Requirement(name + '==' + versions[name]),
                                          wheelhouse / row['filename'], tags=tags)


def _verify_replayed_wheels(item, prefix, directory):
    """Independently observe both offline recipe phases and verify their final receipts."""
    from packaging.requirements import Requirement
    expected = _read_wheel_provenance(item)
    python = str(Path(prefix) / 'bin/python')
    versions = pip_versions(prefix)
    editable = {_distribution_name(row['name']) for row in json.loads(
        run(python, '-m', 'pip', 'list', '--editable', '--format=json').decode())}
    tags = _target_wheel_tags(prefix)
    receipts = Path(directory) / 'receipts'
    actual = {}
    for name in sorted(versions.keys() - editable):
        path = receipts / (name + '.json')
        if path.is_symlink():
            raise RuntimeError('unsafe replayed installed wheel receipt: ' + name)
        if path.is_file():
            actual[name] = json.loads(path.read_bytes())
    if actual.keys() != expected.keys():
        raise RuntimeError('offline installed wheel receipt population differs: '
                           + repr(sorted(actual.keys() ^ expected.keys())))
    for name, row in actual.items():
        if row != expected[name]:
            fields = sorted(key for key in row.keys() | expected[name].keys() if row.get(key) != expected[name].get(key))
            raise RuntimeError('offline installed wheel transformation provenance differs: ' + name + '; fields=' + repr(fields))
        if _captured_install_wheel(prefix, directory, name, Requirement(name + '==' + versions[name]), tags=tags) is None:
            raise RuntimeError('offline installed wheel receipt disappeared: ' + name)


def _installed_wheel_evidence(prefix, requirements, env):
    code = r'''import csv, importlib.metadata, io, json, sys
from pip._vendor.packaging.tags import sys_tags
from pip._vendor.packaging.utils import canonicalize_name
wanted = set(json.loads(sys.argv[1]))
result = {}
for dist in importlib.metadata.distributions():
    name = canonicalize_name(dist.metadata['Name'])
    if name not in wanted:
        continue
    if name in result:
        raise RuntimeError('ambiguous installed distribution: ' + name)
    raw = dist.read_text('RECORD')
    if raw is None:
        continue
    rows = list(csv.reader(io.StringIO(raw)))
    if any(len(row) != 3 or not row[0] for row in rows):
        raise RuntimeError('invalid installed distribution RECORD: ' + name)
    result[name] = {'root': str(dist.locate_file('')), 'version': dist.version,
                    'record': {row[0]: row[1:] for row in rows}}
    if len(result[name]['record']) != len(rows):
        result[name]['record_rows'] = rows
        result[name]['prefix'] = sys.prefix
print(json.dumps({'distributions': result, 'tags': [str(tag) for tag in sys_tags()]}))
'''
    return json.loads(run(str(Path(prefix) / 'bin/python'), '-I', '-c', code,
                          json.dumps(sorted(requirements)), env=env).decode())


def _matches_installed_wheel(path, filename, requirement, evidence, tags):
    """A reusable artifact must represent the actual installed payload, not just its version.

    Wheel data relocation and script rewriting are not inferred. Such wheels are
    admitted only by the normal exact build-context receipt. This predicate is
    deliberately conservative: an unproved match is a cache miss, not a substitute.
    """
    import base64
    import csv
    import io
    import zipfile
    from packaging.utils import parse_wheel_filename
    from packaging.version import Version
    from pathlib import PurePosixPath
    name, version, _, wheel_tags = parse_wheel_filename(filename)
    if requirement.url is not None or Version(evidence['version']) != version:
        return False
    if not requirement.specifier.contains(version, prereleases=True) or not {str(tag) for tag in wheel_tags}.intersection(tags):
        return False
    root = Path(evidence['root']).resolve(strict=True)
    with zipfile.ZipFile(path) as archive:
        members = [entry.filename for entry in archive.infolist() if not entry.is_dir()]
        records = [entry for entry in members if entry.count('/') == 1 and entry.endswith('.dist-info/RECORD')]
        if len(records) != 1:
            raise RuntimeError('invalid reusable wheel RECORD: ' + filename)
        record_name, = records
        if any(not PurePosixPath(entry).parts or PurePosixPath(entry).parts[0].endswith('.data') for entry in members):
            return False
        info = record_name.rsplit('/', 1)[0]
        rows = list(csv.reader(io.StringIO(archive.read(record_name).decode('utf-8'))))
        if any(len(row) != 3 for row in rows) or len({row[0] for row in rows}) != len(rows):
            raise RuntimeError('invalid reusable wheel RECORD: ' + filename)
        expected = {row[0]: row[1:] for row in rows}
    installed = evidence['record']
    regenerated = {}
    if 'record_rows' in evidence:
        # A candidate with different archive claims is not the installed
        # artifact. Do not interpret its RECORD as evidence for these caches.
        claims = {}
        for entry, signature, size in evidence['record_rows']:
            claims.setdefault(entry, []).append([signature, size])
        if (any(fields not in claims.get(entry, ()) for entry, fields in expected.items()
                if entry != record_name) or
                any(len(fields) > 1 and entry not in expected for entry, fields in claims.items())):
            return False
        with _template_operation('validate-reused-wheel'):
            _validate_captured_wheel(path, {name: (str(requirement), requirement)}, filename=filename)
        normalized, regenerated = _installed_record_rows(evidence['record_rows'], name, path)
        installed = {key: list(fields) for key, fields in normalized.items()}
    generated = {info + '/' + leaf for leaf in ('INSTALLER', 'REQUESTED', 'direct_url.json')}
    for extra in installed.keys() - expected.keys():
        if extra in generated:
            continue
        # Pip generates bytecode from an existing source. Other extra entries,
        # including relocated scripts and data, are not assumed to be equivalent.
        try:
            from importlib.util import source_from_cache
            source = source_from_cache(extra)
        except ValueError:
            return False
        if source not in expected:
            return False
    for entry, fields in expected.items():
        if entry == record_name:
            continue
        relative = PurePosixPath(entry)
        if relative.is_absolute() or '..' in relative.parts or relative.as_posix() != entry or '\\' in entry:
            raise RuntimeError('unsafe reusable wheel path: ' + entry)
        if installed.get(entry) != fields:
            return False
    # Validate every archived byte and compare the current installed bytes with
    # the recorded payload. RECORD alone is not evidence after a recipe ran.
    if 'record_rows' not in evidence:
        with _template_operation('validate-reused-wheel'):
            _validate_captured_wheel(path, {name: (str(requirement), requirement)}, filename=filename)
    for entry, fields in expected.items():
        if entry == record_name:
            continue
        actual = root / entry
        if not actual.is_file() or actual.is_symlink() or not actual.resolve().is_relative_to(root):
            return False
        if entry in regenerated:
            continue
        algorithm, _, digest = fields[0].partition('=')
        if actual.stat().st_size != int(fields[1]):
            return False
        value = hashlib.new(algorithm)
        with _template_operation('verify-installed-wheel-member'), actual.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1048576), b''):
                value.update(chunk)
        if base64.urlsafe_b64encode(value.digest()).decode().rstrip('=') != digest:
            return False
    if regenerated:
        prefix = Path(evidence['prefix']).resolve(strict=True)
        if not root.is_relative_to(prefix):
            raise RuntimeError('installed wheel root is outside target prefix: ' + name)
        _verify_generated_bytecode(prefix, root, regenerated, name)
    return True


def _wheel_distribution_key(requirement):
    from packaging.utils import canonicalize_name
    return hashlib.sha256(canonicalize_name(requirement.name).encode()).hexdigest()


def _matching_capture_candidates(requirement, evidence, tags, pip_candidates, *, cache=None, provenance=None):
    from packaging.utils import canonicalize_name, parse_wheel_filename
    if requirement.url is not None:
        return None
    # Only wheels actually built by Pip from this task's frozen local archive
    # index, or independently verified CAS objects from previous captures.
    candidates = []
    if provenance is None:
        path = ROOT / 'environment-cache-provenance.json'
        provenance = json.loads(path.read_bytes()) if path.is_file() else {}
    for filename, record in sorted(provenance.get('pip', {}).items()):
        if not filename.endswith('.whl'):
            continue
        wheel_name, version, _, _ = parse_wheel_filename(filename)
        if wheel_name != canonicalize_name(requirement.name) or not requirement.specifier.contains(version, prereleases=True):
            continue
        source = ROOT / 'caches/pip-index' / filename
        _verified_capture_object(source, record)
        candidates.append((filename, source, record))
    for path in pip_candidates.get(canonicalize_name(requirement.name), ()):
        if path.is_symlink() or not path.is_file():
            raise RuntimeError('unsafe Pip wheel cache entry')
        name, version, _, _ = parse_wheel_filename(path.name)
        if name != canonicalize_name(requirement.name) or not requirement.specifier.contains(version, prereleases=True):
            continue
        origin = path.parent / 'origin.json'
        if origin.is_symlink() or not origin.is_file():
            continue
        row = json.loads(origin.read_bytes())
        import urllib.parse
        url = urllib.parse.urlsplit(row.get('url', ''))
        source = Path(urllib.parse.unquote(url.path))
        if (url.scheme != 'file' or url.netloc or url.query or url.fragment
                or source.parent != ROOT / 'caches/pip-index' or source.is_symlink() or not source.is_file()):
            continue
        sha = row.get('archive_info', {}).get('hashes', {}).get('sha256')
        if not re.fullmatch(r'[a-f0-9]{64}', str(sha)):
            continue
        if provenance.get('pip', {}).get(source.name, {}).get('sha256') != sha or stream_digest(source) != sha:
            raise RuntimeError('cached wheel source differs from the frozen acquisition')
        candidates.append((path.name, path, None))
    if cache is not None:
        by_name = cache / 'distributions' / _wheel_distribution_key(requirement)
        if by_name.is_symlink() or by_name.parent.is_symlink():
            raise RuntimeError('unsafe distribution wheel index')
        for receipt in sorted(by_name.glob('*.json')):
            if receipt.is_symlink() or not receipt.is_file():
                raise RuntimeError('unsafe distribution wheel receipt')
            row = json.loads(receipt.read_bytes())
            filename, record = row['filename'], row['record']
            checked = _wheel_files({filename: record})
            if receipt.stem != record['sha256']:
                raise RuntimeError('distribution wheel receipt identity differs')
            name, version, _, _ = parse_wheel_filename(filename)
            if name != canonicalize_name(requirement.name):
                raise RuntimeError('distribution wheel index contains an unrelated package')
            if not requirement.specifier.contains(version, prereleases=True):
                continue
            source = cache / 'objects' / record['sha256']
            _verified_capture_object(source, checked[filename])
            candidates.append((filename, source, record))
    for filename, source, record in candidates:
        if _matches_installed_wheel(source, filename, requirement, evidence, tags):
            if record is None:
                record = {'sha256': stream_digest(source), 'size': source.stat().st_size}
            return filename, source, record
    return None


def _index_captured_wheel(cache, requirement, filename, record):
    if requirement.url is not None or not (cache / 'objects' / record['sha256']).is_file():
        return
    folder = cache / 'distributions' / _wheel_distribution_key(requirement)
    if any(path.is_symlink() for path in (folder, folder.parent)):
        raise RuntimeError('unsafe distribution wheel index')
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (record['sha256'] + '.json')
    value = {'filename': filename, 'record': record}
    if path.exists() or path.is_symlink():
        if path.is_symlink() or json.loads(path.read_bytes()) != value:
            raise RuntimeError('conflicting distribution wheel receipt')
    else:
        _durable_json(path, value)


def _capture_install_artifacts(item, prefix, requirements_file, wheelhouse, inventory, *, installed_capture=None,
                               verified_receipts=None):
    """One target activation, independent Pip transactions and durable receipts."""
    if any(wheelhouse.iterdir()):
        raise RuntimeError('wheel capture destination must start empty')
    requirements = _capture_requirements(requirements_file.read_text().splitlines())
    if not requirements:
        return {}
    env = runtime_environment(item, offline=False)
    env['PIP_FIND_LINKS'] = str(ROOT / 'caches/pip-index')
    shared = _shared_warm_cache()
    env = _activated_capture_environment(prefix, env, shared=shared)
    pending = dict(requirements)
    wheels = {}
    receipt_keys = {}
    if installed_capture is not None:
        tags = _target_wheel_tags(prefix, env=env)
        for name, (line, requirement) in requirements.items():
            matched = _captured_install_wheel(prefix, installed_capture, name, requirement, tags=tags)
            if matched is None:
                continue
            filename, source, record = matched
            target = wheelhouse / filename
            with _template_operation('retain-actual-installed-wheel'):
                os.link(source, target)
            wheels[filename] = record
            if verified_receipts is not None:
                verified_receipts[name] = json.loads((Path(installed_capture) / 'receipts' / (name + '.json')).read_bytes())
            del pending[name]
    if shared is not None:
        context = os.environ['GPT_TRACE_WHEEL_BUILD_CONTEXT']
        cache = shared / 'wheel-capture-v2'
        objects, records = cache / 'objects', cache / 'records'
        for folder in (cache, objects, records):
            if folder.is_symlink():
                raise RuntimeError('unsafe shared wheel capture store')
            folder.mkdir(parents=True, exist_ok=True)
        for name, (line, requirement) in requirements.items():
            key = _capture_cache_key(context, hashlib.sha256((line + '\n').encode()).hexdigest(), inventory, env)
            receipt = records / (key + '.json')
            receipt_keys[name] = key, receipt
            if name not in pending:
                filename = next(filename for filename in wheels if _capture_wheel_name(filename, requirements) == name)
                record = wheels[filename]
                _publish_capture_object(objects, filename, record, wheelhouse / filename)
                _index_captured_wheel(cache, requirement, filename, record)
                _durable_json(receipt, {'schema': 2, 'key': key, 'wheels': {filename: record}})
                continue
            # An earlier context receipt does not prove the bytes installed now.
            # The real installation path must establish that proof independently.
            if installed_capture is not None:
                continue
            if receipt.is_symlink():
                raise RuntimeError('unsafe wheel capture receipt')
            if not receipt.exists():
                continue
            proof = json.loads(receipt.read_bytes())
            if proof.get('key') != key or proof.get('schema') != 2:
                raise RuntimeError('shared wheel capture identity differs')
            result = _wheel_files(proof['wheels'])
            if len(result) != 1:
                raise RuntimeError('invalid successful wheel capture receipt')
            filename, record = next(iter(result.items()))
            if _capture_wheel_name(filename, requirements) != name or filename in wheels:
                raise RuntimeError('shared wheel capture receipt belongs to another requirement')
            source = _capture_object_path(objects, filename, record)
            _verified_capture_object(source, record)
            target = wheelhouse / filename
            with _template_operation('reuse-native-wheel'):
                with source.open('rb') as src, target.open('xb') as dst:
                    shutil.copyfileobj(src, dst)
                _verified_capture_object(target, record)
            wheels[filename] = record
            del pending[name]
    if not pending:
        return _wheel_files(wheels)
    if pending:
        from packaging.utils import parse_wheel_filename
        pip_candidates = {}
        for path in sorted((Path(env['PIP_CACHE_DIR']) / 'wheels').rglob('*.whl')):
            name, _, _, _ = parse_wheel_filename(path.name)
            if name in pending:
                pip_candidates.setdefault(name, []).append(path)
        provenance_path = ROOT / 'environment-cache-provenance.json'
        provenance = json.loads(provenance_path.read_bytes()) if provenance_path.is_file() else {}
        official = {parse_wheel_filename(filename)[0] for filename in provenance.get('pip', {})
                    if filename.endswith('.whl')}
        eligible = {name: pair for name, pair in pending.items()
                    if pair[1].url is None and (name in official or name in pip_candidates or
                        (shared is not None and (cache / 'distributions' /
                            _wheel_distribution_key(pair[1])).is_dir()))}
        evidence = (_installed_wheel_evidence(prefix, eligible, env) if eligible else
                    {'distributions': {}, 'tags': []})
        tags = set(evidence['tags'])
        for name, (line, requirement) in eligible.items():
            installed = evidence['distributions'].get(name)
            if installed is None or requirement.url is not None:
                continue
            matched = _matching_capture_candidates(requirement, installed, tags, pip_candidates,
                                                    cache=cache if shared is not None else None,
                                                    provenance=provenance)
            if matched is None:
                continue
            filename, source, record = matched
            if shared is not None:
                _publish_capture_object(objects, filename, record, source)
                _index_captured_wheel(cache, requirement, filename, record)
                key, receipt = receipt_keys[name]
                _durable_json(receipt, {'schema': 2, 'key': key, 'wheels': {filename: record}})
            target = wheelhouse / filename
            with _template_operation('reuse-installed-wheel'):
                with source.open('rb') as src, target.open('xb') as dst:
                    shutil.copyfileobj(src, dst)
                _verified_capture_object(target, record)
            wheels[filename] = record
            del pending[name]
    if pending and installed_capture is not None:
        raise RuntimeError('no exact wheel evidence for installed distributions: ' + ', '.join(sorted(pending)))
    for name, (line, requirement) in pending.items():
        with tempfile.TemporaryDirectory(dir=wheelhouse.parent, prefix='.wheel-capture-') as raw:
            scratch = Path(raw)
            request = scratch / 'requirements.txt'
            request.write_text(line + '\n')
            output = scratch / 'wheels'
            output.mkdir()
            failure = None
            try:
                _capture_missing_install_artifacts(prefix, request, output, env)
            except (subprocess.CalledProcessError, TimeoutError) as exc:
                failure = exc
            paths = sorted(output.iterdir())
            if not paths and failure is not None:
                raise failure
            if len(paths) != 1 or paths[0].is_symlink() or not paths[0].is_file() or paths[0].suffix != '.whl':
                raise RuntimeError('Pip did not produce one exact wheel for ' + name) from failure
            path, = paths
            with _template_operation('validate-captured-wheel'):
                _validate_captured_wheel(path, {name: (line, requirement)})
            record = {'sha256': stream_digest(path), 'size': path.stat().st_size}
            if shared is not None:
                _publish_capture_object(objects, path.name, record, path)
                _index_captured_wheel(cache, requirement, path.name, record)
                key, receipt = receipt_keys[name]
                _durable_json(receipt, {'schema': 2, 'key': key, 'wheels': {path.name: record}})
            os.link(path, wheelhouse / path.name)
            wheels[path.name] = record
            if failure is not None:
                raise failure
    return _wheel_files(wheels)


def warm_task(item, artifact, *, common_identity=None):
    if _shared_warm_cache() is not None:
        configure_warm_wheel_context(item, artifact, common_identity)
        prime_shared_pip_cache(item)
    if not (ROOT / "caches/pip-index").is_dir():
        raise RuntimeError("verified host-fetched pip pool is not installed")
    seed_pool_vcs(item)
    _reset_task_warm_outputs(item)
    baseline = pip_versions(pristine_stored_env(item))
    capture_directory = TASK_INPUT_ROOT / 'installed-wheel-capture'
    if capture_directory.exists() or capture_directory.is_symlink():
        raise RuntimeError('unexpected task wheel capture state; preserved')
    prefix = prepare(item, artifact=artifact, offline=False,
                     log=ROOT / "logs" / (item["instance_id"] + ".warm.log"),
                     wheel_capture=capture_directory)
    (ROOT / "task-provenance" / (item["instance_id"] + ".setup.json")).write_text(
        json.dumps(env_inventory(prefix), sort_keys=True))
    with _capture_pip_installations(prefix, capture_directory, runtime_environment(item, offline=False),
                                    phase='eval_setup') as env:
        _timed(item, "warm_eval_setup",
               lambda: _native_recipe(item, prefix, lambda: shell(_with_compiler_cache(item["eval_setup_commands"], prefix), cwd="/testbed",
                             env=env, offline=True, log=ROOT / "logs/eval-warm.log"),
                             ROOT / "logs/eval-warm.log"))
    wheelhouse = ROOT / "wheelhouse" / item["instance_id"]
    wheelhouse.mkdir(parents=True, exist_ok=True)
    inventory = env_inventory(prefix)
    (ROOT / "task-provenance" / (item["instance_id"] + ".json")).write_text(json.dumps(inventory, sort_keys=True))
    packages = json.loads(run(str(prefix / "bin/python"), "-m", "pip", "list", "--format=json").decode())
    editable = json.loads(run(str(prefix / "bin/python"), "-m", "pip", "list", "--editable", "--format=json").decode())
    excluded = {_distribution_name(entry["name"]) for entry in editable}
    direct = json.loads(run(str(prefix / "bin/python"), "-c", """import importlib.metadata,json,re
result={}
for dist in importlib.metadata.distributions():
    raw=dist.read_text('direct_url.json')
    if raw:
        result[re.sub(r'[-_.]+','-',dist.metadata['Name']).lower()]=json.loads(raw)
print(json.dumps(result))
""").decode())
    reqs = []
    native_plan = TASK_INPUT_ROOT / 'native-loading.json'
    if native_plan.is_symlink() or not native_plan.is_file():
        raise RuntimeError('missing selected native loading plan')
    _durable_json(_native_loading_plan_path(item), json.loads(native_plan.read_bytes()))
    certificate = _native_loading_plan(item)
    native = _timed(item, 'warm_elf_closure', lambda: verify_native_elf(prefix,
        scope=_environment_native_scope(item['env_hash']), loading_certificate=certificate))
    if native:
        _native_report(native)
    _install_native_loading_activation(prefix, certificate)
    for entry in packages:
        name = _distribution_name(entry["name"])
        captured = (capture_directory / "receipts" / (name + ".json")).is_file()
        if name in excluded or (baseline.get(name) == entry["version"] and not captured):
            continue
        record = direct.get(name, {})
        if "vcs_info" in record:
            vcs = record["vcs_info"]
            if vcs["vcs"] != "git" or not record["url"].startswith("https://"):
                raise RuntimeError("unsupported public VCS wheel source")
            requirement = "git+" + record["url"] + "@" + vcs["commit_id"]
            if record.get("subdirectory"):
                requirement += "#subdirectory=" + record["subdirectory"]
            reqs.append(entry["name"] + " @ " + requirement)
        else:
            reqs.append(entry["name"] + "==" + entry["version"])
    requirements_file = ROOT / "resolved-requirements.txt"
    requirements_file.write_text("\n".join(reqs) + "\n")
    verified_receipts = {}
    if reqs:
        _timed(item, "warm_capture_wheels",
               lambda: _native_recipe(item, prefix, lambda: _capture_install_artifacts(
                   item, prefix, requirements_file, wheelhouse, inventory, installed_capture=capture_directory,
                   verified_receipts=verified_receipts)))
    _durable_json(_wheel_provenance_path(item), {'schema': 1, 'receipts': verified_receipts})
    requirements_file.unlink()
    shutil.rmtree(capture_directory)
    _timed(item, "warm_freeze_vcs", lambda: freeze_vcs_dependencies(item, prefix))
    pool = ROOT / "caches/wheels"
    pool.mkdir(parents=True, exist_ok=True)
    for path in wheelhouse.iterdir():
        if not path.is_file() or path.is_symlink():
            raise RuntimeError("unexpected wheelhouse entry")
        sha = stream_digest(path)
        stored = pool / sha
        if stored.exists():
            if stream_digest(stored) != sha:
                raise RuntimeError("shared wheel cache changed")
            path.unlink()
            os.link(stored, path)
        else:
            os.link(path, stored)
    _write_warm_state(item)

def freeze_vcs_dependencies(item, prefix):
    script = """import importlib.metadata,json
result=[]
for dist in importlib.metadata.distributions():
    raw=dist.read_text('direct_url.json')
    if raw:
        data=json.loads(raw)
        if 'vcs_info' in data:
            result.append(data)
print(json.dumps(result))
"""
    records = json.loads(run(str(prefix / "bin/python"), "-c", script).decode())
    frozen = []
    folder = ROOT / "caches/git"
    folder.mkdir(exist_ok=True)
    acquired = json.loads(Path('/opt/swe-gym-task/vcs-index.json').read_text())
    indexed = {(row['url'].removesuffix('.git'),row['commit']):row for row in acquired}
    for record in records:
        url, vcs = record["url"], record["vcs_info"]
        commit = vcs["commit_id"]
        if vcs["vcs"] != "git" or not url.startswith("https://") or len(commit) != 40:
            raise RuntimeError("unsupported public VCS dependency contract")
        key = hashlib.sha256((url + "@" + commit).encode()).hexdigest()
        mirror = folder / (key + ".git")
        if not mirror.exists():
            matched=indexed.get((url.removesuffix('.git'),commit))
            if matched is None:
                raise RuntimeError('installed VCS dependency was not previously acquired: '+url)
            source=Path('/opt/swe-gym-task/vcs') / matched['archive']
            if source.is_symlink() or not source.is_dir():
                raise RuntimeError('pinned VCS mirror missing from offline pool')
            shutil.copytree(source,mirror,symlinks=False)
            run("git", "--git-dir", str(mirror), "update-ref", "refs/heads/frozen", commit)
            run("git", "--git-dir", str(mirror), "symbolic-ref", "HEAD", "refs/heads/frozen")
            requested = vcs.get("requested_revision")
            if requested and requested != commit:
                run("git", "--git-dir", str(mirror), "check-ref-format", "refs/heads/" + requested)
                run("git", "--git-dir", str(mirror), "update-ref", "refs/heads/" + requested, commit)
        frozen.append({"url": url, "mirror": str(mirror), "commit": commit})
    (ROOT / "task-provenance" / (item["instance_id"] + ".vcs.json")).write_text(json.dumps(frozen, sort_keys=True))


def configure_vcs_cache(item):
    records = json.loads((ROOT / "task-provenance" / (item["instance_id"] + ".vcs.json")).read_text())
    # Frozen recipes may contain public Git URLs without an explicit revision.
    # Git's standard URL rewrite directs these to their build-time exact commit.
    config = ROOT / "attempt-vcs.gitconfig"
    config.write_text('[protocol "file"]\n\tallow = always\n')
    for record in records:
        mirror = Path(record["mirror"])
        if run("git", "--git-dir", str(mirror), "rev-parse", "HEAD").decode().strip() != record["commit"]:
            raise RuntimeError("frozen VCS dependency changed")
        run("git", "config", "--file", str(config), "--add", "url.file://" + str(mirror) + ".insteadOf", record["url"])
    os.environ["GIT_CONFIG_GLOBAL"] = str(config)



def replay_task_ready(item):
    proof_path = Path("/opt/swe-gym-task/offline-proof.json")
    state_path = Path("/opt/swe-gym-task/replay-state.json")
    prefix = recovery_env_prefix(item)
    try:
        if (proof_path.is_symlink() or not proof_path.is_file() or
                state_path.is_symlink() or not state_path.is_file() or
                json.loads(state_path.read_text()) != {
                    "schema": TASK_RUNTIME_SCHEMA,
                    "instance_id": item["instance_id"]} or
                not prefix.is_dir() or not (prefix / "bin/python").is_file()):
            return False
        if json.loads(proof_path.read_text()) != {
                "base_commit": item["base_commit"], "env_hash": item["env_hash"], "offline": True}:
            return False
        expected = json.loads((ROOT / "task-provenance" / (item["instance_id"] + ".json")).read_text())
        if env_inventory(prefix) != expected:
            return False
        _verify_frozen_wheel_payloads(item, prefix)
        _check_native_loading_ready(item, prefix)
        if run("git", "-C", "/testbed", "rev-parse", "HEAD").decode().strip() != item["base_commit"]:
            return False
        verify_os_packages()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False
    return True


def replay_task(item, artifact, cache):
    _timed(item, "replay_install_cache", lambda: install_setup_cache(item, cache))
    capture = TASK_INPUT_ROOT / 'replay-wheel-capture'
    _require_fresh_capture(capture)
    prefix = prepare(item, artifact=artifact, log=ROOT / "logs/offline.log", wheel_capture=capture)
    evaluation_setup(item, prefix, item["eval_setup_commands"], ROOT / "logs", wheel_capture=capture)
    replay_native_loading(item, prefix)
    shutil.rmtree(capture)
    proof = {"base_commit": item["base_commit"], "env_hash": item["env_hash"], "offline": True}
    path = Path("/opt/swe-gym-task/offline-proof.json")
    path.write_text(json.dumps(proof, sort_keys=True))
    state = Path("/opt/swe-gym-task/replay-state.json")
    state.write_text(json.dumps({"schema": TASK_RUNTIME_SCHEMA,
                                 "instance_id": item["instance_id"]}, sort_keys=True))
    for durable in (path, state):
        with durable.open("rb") as handle:
            os.fsync(handle.fileno())

def install_offline_apt_guard():
    """Validate frozen prerequisites; campaigns never upgrade OS packages."""
    folder = ROOT / "offline-bin"
    folder.mkdir(exist_ok=True)
    (folder / "apt-get").write_text('''#!/usr/bin/python3
import subprocess, sys
args = [arg for arg in sys.argv[1:] if arg not in {"-y", "--yes"}]
if args == ["update"]:
    raise SystemExit(0)
if args and args[0] == "install" and len(args) > 1:
    for package in args[1:]:
        status = subprocess.check_output(["dpkg-query", "-W", "-f=${Status}", package], text=True)
        if status.strip() != "install ok installed":
            raise SystemExit("required frozen OS package is absent: " + package)
    raise SystemExit(0)
raise SystemExit("unsupported offline apt-get recipe")
''')
    (folder / "apt-get").chmod(0o755)


def freeze_downloads():
    """Content-addressed wheelhouse provenance, verified before local activation."""
    records = {}
    for path in sorted((ROOT / "wheelhouse").rglob("*")):
        if path.is_file():
            records[str(path.relative_to(ROOT))] = stream_digest(path)
    (ROOT / "download-provenance.json").write_text(json.dumps(records, sort_keys=True))


def common_environment_ready(prefix, inventory_file, recipe_file, expected_proof):
    probe_files = (inventory_file.with_suffix(".elf.json"), inventory_file.with_suffix(".headers.json"))
    temporary_files = tuple(path.with_suffix(path.suffix + ".tmp")
                            for path in (inventory_file, recipe_file, *probe_files))
    if (prefix.parent.is_symlink() or prefix.is_symlink() or prefix.is_mount()
            or (prefix.exists() and not prefix.is_dir())
            or any(path.is_symlink() or (path.exists() and not path.is_file())
                   for path in (inventory_file, recipe_file, *probe_files, *temporary_files))):
        raise RuntimeError("untrusted Conda checkpoint path: " + str(prefix))
    if recipe_file.exists():
        if (prefix.is_dir() and inventory_file.is_file()
                and recipe_file.read_text() == expected_proof
                and json.loads(inventory_file.read_text()) == env_inventory(prefix)):
            return True
        raise RuntimeError("committed Conda checkpoint differs; preserving " + str(prefix))
    if prefix.exists() or inventory_file.exists() or any(path.exists() for path in (*probe_files, *temporary_files)):
        print("SWE-Gym rebuilding uncommitted environment: " + str(prefix), flush=True)
        inventory_file.unlink(missing_ok=True)
        for path in (*probe_files, *temporary_files):
            path.unlink(missing_ok=True)
    return False


def _durable_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w") as output:
            json.dump(value, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def commit_common_inputs(checkpoint):
    names = {"common-bootstrap": "common-bootstrap-complete.json",
             "common-inputs": "common-inputs-complete.json"}
    _durable_json(ROOT / names[checkpoint["kind"]], checkpoint)


def _native_profile(prefix, *, loader_needed=False, pkgconfig_needed=False, compiler_needed=True,
                    interpreter=None, environment=None):
    """Read the real activated interpreter's build configuration in the guest."""
    code = r'''import json, os, sys, sysconfig, shlex, subprocess, shutil, re
from pathlib import Path
env = dict(os.environ, LC_ALL="C")
roots, library_paths, missing = [], [], []
if sys.argv[3] == "compiler":
    cc = shlex.split(os.environ.get("CC") or sysconfig.get_config_var("CC") or "")
    if not cc or not shutil.which(cc[0]):
        raise RuntimeError("configured target compiler is unavailable: " + repr(cc))
    flags = shlex.split(sysconfig.get_config_var("CFLAGS") or "")
    flags += shlex.split(os.environ.get("CFLAGS", "")) + shlex.split(os.environ.get("CPPFLAGS", ""))
    paths = list(dict.fromkeys(sysconfig.get_path(k) for k in ("include", "platinclude")))
    if not paths or not all(isinstance(p, str) and Path(p).is_dir() for p in paths):
        raise RuntimeError("invalid target interpreter include paths")
    args = cc + flags + [arg for p in paths for arg in ("-I", p)]
    search = subprocess.run(args + ["-E", "-v", "-x", "c", "-"], input="", text=True, env=env, capture_output=True, check=True)
    active = False
    for line in search.stderr.splitlines():
        if line == "#include <...> search starts here:":
            active = True
        elif line == "End of search list.":
            active = False
        elif active and line.startswith(" "):
            path = line.strip().split(" (framework directory)", 1)[0]
            if not Path(path).is_absolute():
                raise RuntimeError("nonabsolute target include directory")
            roots.append(path)
    if not roots:
        raise RuntimeError("target compiler did not report its include search list")
    libs = subprocess.check_output(cc + flags + ["-print-search-dirs"], text=True, env=env)
    libraries = [line.split("=", 1)[1].split(os.pathsep) for line in libs.splitlines() if line.startswith("libraries: =")]
    if len(libraries) != 1:
        raise RuntimeError("target compiler did not report its library search list")
    library_paths = libraries[0]
    probe = subprocess.run(args + ["-M", "-MG", "-MT", "native_probe", "-x", "c", "-"],
        input="#include <Python.h>\n", capture_output=True, text=True, env=env, check=True)
    raw = probe.stdout.replace("\\\n", " ")
    if not raw.startswith("native_probe:"):
        raise RuntimeError("invalid target compiler dependency output")
    for token in shlex.split(raw.split(":", 1)[1]):
        if not Path(token).is_absolute() and not Path(token).is_file():
            missing.append(token)
loader_paths = []
if sys.argv[1] == "loader":
    program = subprocess.check_output(["readelf", "-lW", sys.executable], text=True, env=env)
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", program)
    if len(interpreters) != 1 or not Path(interpreters[0]).is_file():
        raise RuntimeError("target interpreter has no unique executable ELF loader")
    loader = subprocess.check_output([interpreters[0], "--list-diagnostics"], text=True, env=env)
    for line in loader.splitlines():
        if line.startswith("path.system_dirs["):
            value = json.loads(line.split("=", 1)[1])
            if not isinstance(value, str) or not Path(value).is_absolute():
                raise RuntimeError("invalid target ELF loader system directory")
            loader_paths.append(value)
    if not loader_paths:
        raise RuntimeError("target loader did not report system library directories")
    loader_paths += [path for path in os.environ.get("LD_LIBRARY_PATH", "").split(os.pathsep) if Path(path).is_absolute()]
pkgconfig_paths = []
if sys.argv[2] == "pkgconfig":
    pkgconfig = shlex.split(os.environ.get("PKG_CONFIG") or "pkg-config")
    if not pkgconfig or not shutil.which(pkgconfig[0]):
        raise RuntimeError("target pkg-config is unavailable")
    if os.environ.get("PKG_CONFIG_SYSROOT_DIR") not in (None, "", "/"):
        raise RuntimeError("target pkg-config uses a non-system sysroot")
    defaults = os.environ.get("PKG_CONFIG_LIBDIR")
    if defaults is None:
        defaults = subprocess.check_output(pkgconfig + ["--variable=pc_path", "pkg-config"],
                                           text=True, env=env).strip()
        if not defaults:
            raise RuntimeError("target pkg-config did not expose its default search paths")
    pkgconfig_paths = list(dict.fromkeys(path for path in
        (os.environ.get("PKG_CONFIG_PATH", "") + os.pathsep + defaults).split(os.pathsep) if path))
    if not pkgconfig_paths or any(not Path(path).is_absolute() for path in pkgconfig_paths):
        raise RuntimeError("target pkg-config has no absolute search path population")
print("GPTTRACE_NATIVE_PROFILE " + json.dumps({"headers": roots, "libraries": library_paths,
    "loader": loader_paths, "pkgconfig": pkgconfig_paths,
    "tools": os.environ["PATH"].split(os.pathsep), "missing": sorted(set(missing))}))
'''
    if interpreter is None:
        command = (str(CONDA), 'run', '--prefix', str(prefix), '--no-capture-output', str(Path(prefix) / 'bin/python'))
        environment = build_limits()
    else:
        command = (str(interpreter),)
        if environment is None:
            raise RuntimeError('native profile needs the active metadata environment')
    output = run(*command, '-I', '-c', code,
                 'loader' if loader_needed else 'none',
                 'pkgconfig' if pkgconfig_needed else 'none',
                 'compiler' if compiler_needed else 'none', env=environment).decode()
    marker = 'GPTTRACE_NATIVE_PROFILE '
    rows = [line[len(marker):] for line in output.splitlines() if line.startswith(marker)]
    if len(rows) != 1:
        raise RuntimeError('target native profile did not produce a unique record')
    return json.loads(rows[0])


def _native_paths(kind, name, profile):
    if kind == 'tool':
        roots, leaves = profile['tools'], [name]
    elif kind == 'header':
        roots, leaves = profile['headers'], [name]
    elif kind == 'pkgconfig':
        roots, leaves = profile['pkgconfig'], [name + '.pc']
    else:
        roots = profile['loader'] if kind == 'soname' else profile['libraries']
        leaves = [name] if kind == 'soname' else ['lib' + name + '.so', 'lib' + name + '.a']
    paths = set()
    for root in roots:
        if not isinstance(root, str) or not root.startswith('/'):
            continue
        absolute = os.path.normpath(root)
        for leaf in leaves:
            path = os.path.normpath(absolute + '/' + leaf).lstrip('/')
            prefixes = ('usr/bin/', 'bin/', 'usr/sbin/', 'sbin/') if kind == 'tool' else ('usr/include/', 'usr/lib/', 'lib/', 'lib64/', 'usr/lib64/')
            if kind == 'pkgconfig':
                prefixes = ('usr/lib/', 'lib/', 'lib64/', 'usr/lib64/', 'usr/share/pkgconfig/')
            if path.startswith(prefixes):
                paths.add(path)
                # Debian usrmerge names both spellings of the same guest path.
                if path.startswith(('lib/', 'lib64/', 'bin/', 'sbin/')):
                    paths.add('usr/' + path)
    return sorted(paths)


def _native_diagnostics(text):
    """Only explicit native lookup failure diagnostics."""
    patterns = {
        'header': r'fatal error:\s*([A-Za-z0-9_.+/-]+): No such file or directory',
        'library': r'(?:ld|ld\.gold|ld\.lld):[^\n]*?cannot find -l([A-Za-z0-9_.+-]+)(?=[:\s]|$)',
        'soname': r'([A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)*): cannot open shared object file: No such file or directory',
    }
    observed = {(kind, name) for kind, expression in patterns.items() for name in re.findall(expression, text)}
    # pkgconf and pkg-config report the actual module identifier, which is not
    # necessarily the library name or the distribution package name.
    for expression in (
            r"^\s*Package ([A-Za-z0-9_.+-]+) was not found in the pkg-config search path\.",
            r"^\s*No package '([A-Za-z0-9_.+-]+)' found\s*$",
            r"^\s*Package '([A-Za-z0-9_.+-]+)', required by '[^'\n]+', not found\s*$"):
        observed.update(('pkgconfig', name) for name in re.findall(expression, text, re.M))
    # Shell lookup errors are executable identities, not APT package names.
    for expression in (
            r"^[ \t]*(?:(?:/usr)?/bin/)?(?:sh|dash): [0-9]+: ([A-Za-z0-9_][A-Za-z0-9_.+-]*): not found[ \t]*$",
            r"^[ \t]*(?:(?:/usr)?/bin/)?bash: (?:line [0-9]+: )?([A-Za-z0-9_][A-Za-z0-9_.+-]*): command not found[ \t]*$"):
        observed.update(('tool', name) for name in re.findall(expression, text, re.M))
    return observed


def _native_requests(prefix, observations, *, profile=None, scope=None, interpreter=None, environment=None):
    if not observations:
        return {}
    if profile is None:
        profile = _native_profile(prefix, loader_needed=any(kind == 'soname' for kind, _ in observations),
                                  pkgconfig_needed=any(kind == 'pkgconfig' for kind, _ in observations),
                                  compiler_needed=any(kind in {'header', 'library'} for kind, _ in observations),
                                  interpreter=interpreter, environment=environment)
    result = {}
    for kind, name in sorted(observations):
        if kind == 'tool' and shutil.which(name, path=os.pathsep.join(profile['tools'])) is not None:
            continue
        if kind == 'pkgconfig' and any((Path(root) / (name + '.pc')).is_file()
                                       for root in profile['pkgconfig']):
            # A present module can fail because one of its own Requires is
            # absent. Do not request its provider again; retain missing peers.
            continue
        paths = _native_paths(kind, name, profile)
        if not paths:
            raise RuntimeError('target did not expose a system search path for ' + kind + ':' + name)
        identity = hashlib.sha256(json.dumps(paths, separators=(',', ':')).encode()).hexdigest()
        result[kind + ':' + name + '@' + identity] = paths
    return _private_os_tools()['scoped_native_requirements'](result, scope)


def _native_report(requirements):
    runpy.run_path(str(ROOT / 'os_packages.py'))['report_native_requirements'](requirements, ROOT)


def _native_recipe(item, prefix, callback, log=None):
    try:
        return callback()
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        text = str(exc)
        for field in ('stdout', 'stderr'):
            detail = getattr(exc, field, None)
            if isinstance(detail, bytes):
                text += '\n' + detail.decode(errors='replace')
            elif isinstance(detail, str):
                text += '\n' + detail
        observations = getattr(exc, 'native_observations', None)
        if observations is None:
            observations = _native_diagnostics(text)
        if observations and os.environ.get('GPT_TRACE_NATIVE_ROUND'):
            requirements = _native_requests(prefix, observations, scope=_environment_native_scope(item['env_hash']))
            if requirements:
                _native_report(requirements)
        raise


def _elf_program(path):
    import struct
    with Path(path).open('rb') as stream:
        ident = stream.read(16)
        if not ident.startswith(b'\x7fELF'):
            return None
        if len(ident) != 16 or ident[4] not in (1, 2) or ident[5] not in (1, 2):
            raise RuntimeError('invalid installed ELF identification: ' + str(path))
        wide = ident[4] == 2
        endian = '<' if ident[5] == 1 else '>'
        header = struct.Struct(endian + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH'))
        row = header.unpack(stream.read(header.size))
        kind, machine, phoff, entsize, count = row[0], row[1], row[4], row[8], row[9]
        entry = struct.Struct(endian + ('IIQQQQQQ' if wide else 'IIIIIIII'))
        size = os.fstat(stream.fileno()).st_size
        if count == 65535 or (count and entsize != entry.size) or phoff + count * entsize > size:
            raise RuntimeError('unsupported installed ELF program table: ' + str(path))
        interpreter = None
        dynamic = False
        for index in range(count):
            stream.seek(phoff + index * entsize)
            segment = entry.unpack(stream.read(entry.size))
            if segment[0] == 2:
                dynamic = True
            elif segment[0] == 3:
                offset, length = (segment[2], segment[5]) if wide else (segment[1], segment[4])
                if interpreter is not None or not 1 < length <= size - offset:
                    raise RuntimeError('invalid installed ELF interpreter: ' + str(path))
                stream.seek(offset)
                raw = stream.read(length)
                if not raw.endswith(b'\0') or b'\0' in raw[:-1]:
                    raise RuntimeError('invalid installed ELF interpreter path: ' + str(path))
                interpreter = os.fsdecode(raw[:-1])
                if not Path(interpreter).is_absolute():
                    raise RuntimeError('nonabsolute ELF interpreter: ' + str(path))
        return {'abi': (ident[4], ident[5], machine), 'kind': kind,
                'interpreter': interpreter, 'dynamic': dynamic}


def _elf_python_initializers(path):
    output = run('readelf', '--dyn-syms', '--wide', str(path)).decode(errors='strict')
    names = set()
    for line in output.splitlines():
        fields = line.split()
        if (len(fields) >= 8 and fields[0].endswith(':') and fields[0][:-1].isdigit()
                and fields[4] in ('GLOBAL', 'WEAK') and fields[6] != 'UND'
                and fields[7].startswith('PyInit_')):
            names.add(fields[7].removeprefix('PyInit_'))
    return names


def _elf_exports_python_module(path):
    return bool(_elf_python_initializers(path))


class NativeELFRelocationError(RuntimeError):
    def __init__(self, message, requirements):
        super().__init__(message)
        self.requirements = requirements


def _elf_loader_missing(loader, program, env, *, extension=None, search_paths=False):
    # Use the actual target loader. LD_TRACE_LOADED_OBJECTS maps dependencies
    # and reports missing transitive DSOs without executing constructors/main.
    # The Python executable supplies the extension's interpreter context.
    if not Path(loader).is_file():
        raise RuntimeError('target ELF interpreter is absent: ' + str(loader))
    if env.get('LD_AUDIT'):
        raise RuntimeError('ELF trace cannot execute a loader audit module')
    environment = dict(env, LC_ALL='C', LD_TRACE_LOADED_OBJECTS='1')
    private_root = _private_os_tools()['PRIVATE_LIBRARY_ROOT']
    private = any(Path(value).is_relative_to(private_root) for value in env.get('LD_LIBRARY_PATH', '').split(os.pathsep))
    if private:
        environment.update(LD_WARN='yes', LD_BIND_NOW='yes')
    environment.pop('LD_DEBUG_OUTPUT', None)
    environment.pop('LD_DEBUG', None)
    if extension is not None:
        if any(character.isspace() or character == ':' for character in str(extension)):
            raise RuntimeError('unsupported ELF preload path: ' + str(extension))
        argv = [str(loader), '--preload', str(extension), str(program)]
    else:
        argv = [str(loader), str(program)]
    with _template_operation('elf-loader-closure'):
        result = subprocess.run(argv, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    output = result.stdout.decode(errors='replace') + '\n' + result.stderr.decode(errors='replace')
    unresolved = re.findall(r'^\s*(\S+)\s+=>\s+not found\s*$', output, re.M)
    if any(not re.fullmatch(r'[A-Za-z0-9_.+-]+', name) for name in unresolved):
        raise RuntimeError('ELF loader reported a non-system library lookup: ' + repr(unresolved))
    missing = set(unresolved)
    missing.update(name for kind, name in _native_diagnostics(output) if kind == 'soname')
    # Keep ABI incompatibilities distinct from missing SONAMEs. An observation
    # round may collect both, but a normal loader verification remains strict.
    if re.search(r"wrong ELF class|invalid ELF header", output):
        raise RuntimeError('incompatible target ELF closure for ' + str(extension or program) + ': ' + output[-2000:])
    relocation = None
    if re.search(r"version [`'\"][^\n]+?not found", output):
        relocation = 'incompatible target ELF closure for ' + str(extension or program)
    elif private and not missing and re.search(r'undefined symbol:|symbol lookup error:', output):
        relocation = 'private ELF relocation ABI differs for ' + str(extension or program)
    if result.returncode and not missing and relocation is None:
        raise RuntimeError('target ELF loader probe failed for ' + str(extension or program) + ': ' + output[-2000:])
    if not output.strip():
        raise RuntimeError('target ELF loader returned no closure for ' + str(extension or program))
    if extension is not None and not missing and relocation is None:
        if not any(line.strip().startswith(str(extension) + ' (') for line in output.splitlines()):
            raise RuntimeError('target ELF loader did not map the requested extension: ' + str(extension))
    def checked(requirements):
        if relocation is not None:
            raise NativeELFRelocationError(relocation + ': ' + output, requirements)
        return requirements
    if not search_paths:
        return checked({('soname', name) for name in missing})
    if not missing:
        return checked({})
    environment['LD_DEBUG'] = 'libs'
    with _template_operation('elf-loader-search-paths'):
        traced = subprocess.run(argv, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    paths = {name: set() for name in missing}
    current = None
    for line in traced.stderr.decode(errors='strict').splitlines():
        match = re.search(r'find library=(\S+) \[\d+\]; searching', line)
        if match:
            current = match.group(1)
        match = re.search(r'trying file=(/\S+)\s*$', line)
        if match and current in paths:
            candidate = os.path.normpath(match.group(1)).lstrip('/')
            if candidate.endswith('/' + current) and candidate.startswith(('usr/lib/', 'lib/', 'lib64/', 'usr/lib64/')):
                paths[current].add(candidate)
                if candidate.startswith(('lib/', 'lib64/')):
                    paths[current].add('usr/' + candidate)
    result = {}
    for name, candidates in sorted(paths.items()):
        if not candidates:
            raise RuntimeError('target loader exposed no system search path for ' + name)
        candidates = sorted(candidates)
        identity = hashlib.sha256(json.dumps(candidates, separators=(',', ':')).encode()).hexdigest()
        result['soname:' + name + '@' + identity] = candidates
    return checked(result)


def _target_elf_inventory(prefix, selected, *, scope=None):
    code = r'''import importlib.metadata, importlib.machinery, json, os, sys
from pathlib import Path
from pip._vendor.packaging.utils import canonicalize_name
wanted = json.loads(sys.argv[1])
roots = {}
for dist in importlib.metadata.distributions():
    name = canonicalize_name(dist.metadata['Name'])
    if wanted is not None and name not in wanted:
        continue
    # A canonical name identifies a requirement, not a physical installation.
    # The loader needs every recorded file, including independently visible
    # vendored distributions. Do not select one distribution by path precedence.
    paths = roots.setdefault(name, set())
    files = dist.files
    if files is not None:
        paths.update(str(dist.locate_file(path).absolute()) for path in files)
print(json.dumps({'python': sys.executable, 'prefix': sys.prefix,
                  'env': dict(os.environ),
                  'distributions': {name: sorted(paths) for name, paths in roots.items()},
                  'extension_suffixes': importlib.machinery.EXTENSION_SUFFIXES,
                  'sys_path': sys.path}))
'''
    env = build_limits()
    if scope is not None:
        env = _private_os_tools()['private_library_environment'](scope, env, prefix=prefix)
    output = run(str(CONDA), 'run', '--prefix', str(prefix), '--no-capture-output',
                 str(Path(prefix) / 'bin/python'), '-I', '-c', code,
                 json.dumps(None if selected is None else sorted(selected)), env=env)
    result = json.loads(output.decode())
    if Path(result['prefix']).resolve(strict=True) != Path(prefix).resolve(strict=True):
        raise RuntimeError('target ELF inventory belongs to another interpreter')
    return result



def _native_loading_path(prefix, name, sha=None):
    prefix = Path(prefix).resolve(strict=True)
    if (not isinstance(name, str) or not name or Path(name).is_absolute()
            or Path(name).as_posix() != name or any(part in ('', '.', '..') for part in name.split('/'))):
        raise RuntimeError('invalid native loading member: ' + repr(name))
    path = prefix / name
    actual = path.resolve(strict=True)
    if not actual.is_relative_to(prefix) or not actual.is_file():
        raise RuntimeError('native loading member escaped its target prefix: ' + name)
    if sha is not None and (not re.fullmatch(r'[0-9a-f]{64}', sha) or stream_digest(actual) != sha):
        raise RuntimeError('native loading member bytes differ: ' + name)
    return path


def _native_loading_module(path, evidence):
    """Derive import names from the actual interpreter search namespace."""
    names = set()
    suffixes = sorted(evidence['extension_suffixes'], key=len, reverse=True)
    for directory in evidence['sys_path']:
        base = Path(directory)
        if not base.is_absolute() or not path.is_relative_to(base):
            continue
        relative = path.relative_to(base)
        for suffix in suffixes:
            if relative.name.endswith(suffix):
                parts = (*relative.parts[:-1], relative.name[:-len(suffix)])
                if all(part.isidentifier() for part in parts):
                    names.add('.'.join(parts))
                break
    return sorted(names)


def _native_extension_shadowed(prefix, path, initializers, evidence, owned, target_abi):
    """Identify a non-selected filename variant of an owned Python module.

    FileFinder tries the interpreter's extension suffixes in order. A wheel
    can contain several ABI variants of the same module. Only the first
    existing target filename is an independent ordinary import entrypoint.
    An unowned, ambiguous or invalid selected member cannot justify omitting
    another file. Explicit path-based loads remain outside this root model.
    """
    if len(initializers) != 1:
        return False
    name, = initializers
    if not name.isidentifier() or not path.name.startswith(name + '.'):
        return False
    for suffix in evidence['extension_suffixes']:
        candidate = path.with_name(name + suffix)
        if not candidate.is_file():
            continue
        if (candidate == path or candidate not in owned
                or not candidate.resolve(strict=True).is_relative_to(prefix)
                or len(_native_loading_module(candidate, evidence)) != 1):
            return False
        elf = _elf_program(candidate)
        return bool(elf and elf['dynamic'] and elf['kind'] == 3
                    and not elf['interpreter'] and elf['abi'] == target_abi
                    and _elf_python_initializers(candidate) == initializers)
    return False


def _native_loading_probe(python, env, root, module, providers):
    """Run the actual Python initialization, not an isolated ELF preload.

    This is executed only inside the isolated target guest. The selected
    extension and every reported provider must be mapped in that process.
    """
    if env.get('LD_PRELOAD') or env.get('LD_AUDIT'):
        raise RuntimeError('uncontrolled loader injection during native import proof')
    code = r'''import importlib, json, os, sys
name, expected, providers, output = sys.argv[1:]
providers = json.loads(providers)
result = {}
try:
    module = importlib.import_module(name)
except ImportError as exc:
    result = {'status': 'import-error', 'detail': str(exc)}
else:
    origin = getattr(getattr(module, '__spec__', None), 'origin', None)
    if not origin or not os.path.samefile(origin, expected):
        raise RuntimeError('native import resolved another extension: ' + repr(origin))
    def identity(path):
        st = os.stat(path)
        return (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    mapped = set()
    with open('/proc/self/maps') as stream:
        for line in stream:
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[5].startswith('/') and int(fields[4]):
                major, minor = fields[3].split(':')
                mapped.add((int(major, 16), int(minor, 16), int(fields[4])))
    if identity(expected) not in mapped:
        raise RuntimeError('native import did not map the expected extension')
    result = {'status': 'loaded', 'providers': sorted(key for key, path in providers.items()
                                                       if identity(path) in mapped)}
with open(output, 'x') as stream:
    json.dump(result, stream, sort_keys=True)
'''
    with tempfile.TemporaryDirectory(prefix='gpttrace-native-import-') as raw:
        output = Path(raw) / 'result.json'
        run(str(python), '-I', '-B', '-c', code, module, str(root),
            json.dumps({key: str(path) for key, path in providers.items()}, sort_keys=True),
            str(output), env=env)
        if output.is_symlink() or not output.is_file():
            raise RuntimeError('native import returned no result')
        result = json.loads(output.read_bytes())
    if (result.get('status') == 'loaded' and set(result) == {'status', 'providers'}
            and result['providers'] == sorted(set(result['providers']))
            and set(result['providers']) <= providers.keys()):
        return result
    if (result.get('status') == 'import-error' and set(result) == {'status', 'detail'}
            and isinstance(result['detail'], str)):
        return result
    raise RuntimeError('invalid target native import evidence')


def _native_loading_providers(prefix, evidence, names):
    """Index only files owned by the installed Pip/Conda population.

    Exact SONAME, basename and target ELF ABI are required. No package-name
    heuristics, filesystem-wide search, or implicit provider preference.
    """
    prefix = Path(prefix).resolve(strict=True)
    python = _elf_program(evidence['python'])
    paths = {Path(raw) for files in evidence['distributions'].values() for raw in files
             if Path(raw).name in names}
    for record in sorted((prefix / 'conda-meta').glob('*.json')):
        if record.is_symlink() or not record.is_file():
            raise RuntimeError('unsafe installed Conda ownership record')
        for name in json.loads(record.read_bytes())['files']:
            if Path(name).name in names:
                paths.add(prefix / name)
    result = {name: {} for name in names}
    for path in sorted(paths):
        if not path.is_absolute() or not path.is_relative_to(prefix) or not path.is_file():
            continue
        relative = path.relative_to(prefix).as_posix()
        path = _native_loading_path(prefix, relative)
        elf = _elf_program(path)
        if not elf or not elf['dynamic'] or elf['kind'] != 3 or elf['abi'] != python['abi']:
            continue
        output = run('readelf', '-dW', str(path)).decode(errors='strict')
        if re.findall(r'\(SONAME\).*?\[([^\]]+)\]', output) != [path.name]:
            continue
        sha = stream_digest(path)
        # Identical bytes at different paths can have different $ORIGIN
        # semantics. Keep every distinct installed path.
        result[path.name][relative] = {'path': relative, 'sha256': sha}
    return {name: sorted(rows.values(), key=lambda row: (row['sha256'], row['path']))
            for name, rows in result.items()}


def _native_loading_paths(prefix, bindings):
    if not isinstance(bindings, dict):
        raise RuntimeError('invalid native loading bindings')
    paths = {}
    target = _elf_program(Path(prefix) / 'bin/python')
    for name, row in sorted(bindings.items()):
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)*', name)
                or not isinstance(row, dict) or set(row) != {'path', 'sha256'}):
            raise RuntimeError('invalid native loading provider identity')
        path = _native_loading_path(prefix, row['path'], row['sha256'])
        elf = _elf_program(path)
        dynamic = run('readelf', '-dW', str(path)).decode(errors='strict')
        if (not elf or not elf['dynamic'] or elf['kind'] != 3 or elf['abi'] != target['abi']
                or re.findall(r'\(SONAME\).*?\[([^\]]+)\]', dynamic) != [name]):
            raise RuntimeError('native loading provider ABI or SONAME differs: ' + name)
        paths[name] = path
    return paths


def _native_loading_environment(env, directory, providers):
    result = dict(env)
    old = result.get('LD_LIBRARY_PATH', '')
    parts = old.split(os.pathsep) if old else []
    if any(not Path(part).is_absolute() for part in parts):
        raise RuntimeError('uncontrolled relative loader path in native configuration')
    for name, path in providers.items():
        for part in parts:
            existing = Path(part) / name
            if existing.is_file() and not existing.samefile(path):
                raise RuntimeError('native loading configuration conflicts with activated provider: ' + name)
    if providers and str(directory) not in parts:
        result['LD_LIBRARY_PATH'] = os.pathsep.join([*parts, str(directory)])
    return result


def _native_loading_aliases(directory, providers):
    directory = Path(directory)
    if directory.resolve() != directory.absolute():
        raise RuntimeError('unsafe native loading alias directory')
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not directory.is_dir() or set(path.name for path in directory.iterdir()) - providers.keys():
        raise RuntimeError('native loading directory contains unplanned entries')
    for name, provider in providers.items():
        alias = directory / name
        if not alias.exists() and not alias.is_symlink():
            alias.symlink_to(os.path.relpath(provider, directory))
        if not alias.is_symlink() or alias.resolve(strict=True) != provider.resolve(strict=True):
            raise RuntimeError('native loading alias differs from plan: ' + name)


def _native_loading_imports(prefix, evidence, roots, bindings, directory):
    providers = _native_loading_paths(prefix, bindings)
    _native_loading_aliases(directory, providers)
    env = _native_loading_environment(evidence['env'], directory, providers)
    results = {}
    for relative, row in sorted(roots.items()):
        path = _native_loading_path(prefix, relative, row['sha256'])
        if row['module'] not in _native_loading_module(path, evidence):
            raise RuntimeError('native loading import is outside target namespace: ' + relative)
        results[relative] = _native_loading_probe(evidence['python'], env, path, row['module'], providers)
    return results


def certify_native_loading(prefix, *, selected, scope=None, budget):
    """Explore loader configurations for one exact installed candidate.

    This operation does not choose package archives or claim that a wheelhouse
    is an installed recipe. It returns explicit alternatives with real import
    evidence for Python roots whose isolated ELF trace is unresolved.
    """
    prefix = Path(prefix).resolve(strict=True)
    if type(budget) is not int or budget < 1:
        raise ValueError('native loading search budget must be positive')
    evidence = _target_elf_inventory(prefix, None, scope=scope)
    roots, observations, other = {}, {}, {}
    def trace(loader, program, env, *, extension=None, search_paths=False):
        missing = _elf_loader_missing(loader, program, env, extension=extension, search_paths=search_paths)
        if not missing:
            return missing
        if extension is None:
            other.update(missing)
        else:
            relative = Path(extension).relative_to(prefix).as_posix()
            names = _native_loading_module(Path(extension), evidence)
            if len(names) != 1:
                raise RuntimeError('native extension has no unique import identity: ' + relative)
            roots[relative] = {'module': names[0], 'sha256': stream_digest(extension)}
            observations[relative] = missing
        return missing
    verify_native_elf(prefix, selected=selected, scope=scope, loader_probe=trace)
    frontier = [{}]
    seen, valid, rejected = set(), [], []
    # Branch only on an actual missing import dependency. An otherwise
    # successful import never causes exploratory library injection.
    candidates = {}
    while frontier:
        bindings = frontier.pop()
        key = json.dumps(bindings, sort_keys=True, separators=(',', ':'))
        if key in seen:
            continue
        if len(seen) >= budget:
            raise RuntimeError('native loading configuration search budget exhausted')
        seen.add(key)
        with tempfile.TemporaryDirectory(prefix='gpttrace-native-links-') as raw:
            directory = Path(raw)
            results = _native_loading_imports(prefix, evidence, roots, bindings, directory)
            remaining = {}
            if all(row['status'] == 'loaded' for row in results.values()):
                certified = {str(prefix / path) for path in roots}
                providers = _native_loading_paths(prefix, bindings)
                def check(loader, program, env, *, extension=None, search_paths=False):
                    if extension is not None and str(extension) in certified:
                        return {}
                    return _elf_loader_missing(loader, program, _native_loading_environment(env, directory, providers),
                                               extension=extension, search_paths=search_paths)
                remaining = verify_native_elf(prefix, selected=selected, scope=scope, loader_probe=check)
        errors = [row['detail'] for row in results.values() if row['status'] != 'loaded']
        mapped = {root: row['providers'] for root, row in results.items() if row['status'] == 'loaded'}
        used = {name for names in mapped.values() for name in names}
        if not errors and not remaining and used == bindings.keys():
            valid.append({'bindings': bindings, 'mapped': mapped})
            continue
        rejected.append({'bindings': bindings, 'results': results, 'unresolved': remaining})
        absent = set()
        for error in errors:
            match = re.fullmatch(r'([A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)*): cannot open shared object file: No such file or directory', error)
            if match is None or match[1] in bindings:
                break
            absent.add(match[1])
        else:
            if absent:
                for name in sorted(absent - candidates.keys()):
                    candidates.update(_native_loading_providers(prefix, evidence, {name}))
                # Any admissible configuration must resolve every missing
                # SONAME. Branch on the most constrained one, not the Cartesian
                # product of all libraries seen in archive metadata.
                name = min(absent, key=lambda value: (len(candidates[value]), value))
                frontier.extend({**bindings, name: row} for row in reversed(candidates[name]))
    return {'schema': 1, 'coverage': 'observed-python-extension-roots',
            'roots': roots, 'alternatives': sorted(valid, key=lambda row: json.dumps(row, sort_keys=True)),
            'unresolved_executables': {} if valid else _private_os_tools()['scoped_native_requirements'](other, scope),
            'isolated_trace_observations': observations, 'rejected': rejected}


def _validate_native_loading_certificate(certificate):
    if (not isinstance(certificate, dict) or set(certificate) != {'schema', 'roots', 'bindings', 'mapped'}
            or certificate['schema'] != 1 or any(not isinstance(certificate[key], dict)
                for key in ('roots', 'bindings', 'mapped'))
            or certificate['mapped'].keys() != certificate['roots'].keys()):
        raise RuntimeError('invalid locked native loading certificate')
    def valid_path(value):
        return (isinstance(value, str) and value and not Path(value).is_absolute()
                and all(part not in ('', '.', '..') for part in value.split('/')))
    def valid_sha(value):
        return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
    for path, row in certificate['roots'].items():
        if (not valid_path(path) or not isinstance(row, dict) or set(row) != {'module', 'sha256'}
                or not valid_sha(row['sha256']) or not isinstance(row['module'], str)
                or not all(part.isidentifier() for part in row['module'].split('.'))):
            raise RuntimeError('invalid locked native import root')
    for name, row in certificate['bindings'].items():
        if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)*', name)
                or not isinstance(row, dict) or set(row) != {'path', 'sha256'}
                or not valid_path(row['path']) or not valid_sha(row['sha256'])):
            raise RuntimeError('invalid locked native provider')
    used = set()
    for names in certificate['mapped'].values():
        if (not isinstance(names, list) or not all(isinstance(name, str) for name in names)
                or names != sorted(set(names)) or not set(names) <= certificate['bindings'].keys()):
            raise RuntimeError('invalid locked native mapping')
        used.update(names)
    if used != certificate['bindings'].keys():
        raise RuntimeError('locked native loading has unused bindings')


def verify_native_loading_certificate(prefix, certificate, *, scope=None, directory):
    _validate_native_loading_certificate(certificate)
    prefix = Path(prefix).resolve(strict=True)
    evidence = _target_elf_inventory(prefix, None, scope=scope)
    results = _native_loading_imports(prefix, evidence, certificate['roots'], certificate['bindings'], directory)
    if any(row['status'] != 'loaded' or row['providers'] != certificate['mapped'][relative]
           for relative, row in results.items()):
        raise RuntimeError('locked native loading certificate differs from actual imports: ' + repr(results))
    return _native_loading_environment(evidence['env'], directory,
                                      _native_loading_paths(prefix, certificate['bindings']))



def _native_loading_plan_path(item):
    return ROOT / 'task-provenance' / (item['instance_id'] + '.native-loading.json')


def _native_loading_plan(item):
    path = _native_loading_plan_path(item)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('locked native loading plan is absent')
    plan = json.loads(path.read_bytes())
    if (not isinstance(plan, dict) or set(plan) != {'scope', 'status', 'uninspected', 'certificate'}
            or not re.fullmatch(r'[0-9a-f]{64}', plan['scope'])
            or plan['status'] not in ('proved', 'not-targeted')):
        raise RuntimeError('invalid locked native loading plan')
    certificate = plan['certificate']
    _validate_native_loading_certificate(certificate)
    if (plan['status'] == 'not-targeted' and certificate !=
            {'schema': 1, 'roots': {}, 'bindings': {}, 'mapped': {}}):
        raise RuntimeError('unproved native scope cannot authorize bindings')
    return certificate


def _native_loading_directory(prefix):
    return Path(prefix).resolve(strict=True) / 'etc' / 'gpttrace-native-loading'


def _install_native_loading_activation(prefix, certificate):
    """Activate only the exact locked alias directory, never package directories."""
    prefix = Path(prefix).resolve(strict=True)
    directory = _native_loading_directory(prefix)
    providers = _native_loading_paths(prefix, certificate['bindings'])
    if not providers:
        if directory.exists() and any(directory.iterdir()):
            raise RuntimeError('unplanned native loading aliases')
        return
    _native_loading_aliases(directory, providers)
    marker = 'GPTTRACE_NATIVE_LOADING_' + hashlib.sha256(os.fsencode(str(prefix))).hexdigest()
    quoted = shlex.quote(str(directory))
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
        target = prefix / 'etc' / 'conda' / name / 'gpttrace-native-loading.sh'
        target.parent.mkdir(parents=True, exist_ok=True)
        if any(path.is_symlink() for path in (target, *target.parents)):
            raise RuntimeError('unsafe native loading activation path')
        if target.exists():
            if target.read_text() != contents:
                raise RuntimeError('native loading activation differs from locked plan')
        else:
            with target.open('x') as output:
                output.write(contents)
            target.chmod(0o444)


def _check_native_loading_ready(item, prefix):
    certificate = _native_loading_plan(item)
    directory = _native_loading_directory(prefix)
    providers = _native_loading_paths(prefix, certificate['bindings'])
    if directory.resolve() != directory.absolute():
        raise RuntimeError('unsafe locked native loading directory')
    if (directory.exists() or providers) and (not directory.is_dir()
            or {path.name for path in directory.iterdir()} != providers.keys()):
        raise RuntimeError('locked native loading alias population differs')
    for name, provider in providers.items():
        alias = directory / name
        if not alias.is_symlink() or not alias.samefile(provider):
            raise RuntimeError('locked native loading alias differs: ' + name)
    for path, row in certificate['roots'].items():
        _native_loading_path(prefix, path, row['sha256'])


def replay_native_loading(item, prefix):
    certificate = _native_loading_plan(item)
    if certificate['roots'] or certificate['bindings']:
        verify_native_loading_certificate(prefix, certificate,
            scope=_environment_native_scope(item['env_hash']), directory=_native_loading_directory(prefix))
    _install_native_loading_activation(prefix, certificate)


def verify_native_elf(prefix, *, selected=None, scope=None, relocation_errors=None, loader_probe=None, loading_certificate=None):
    """Trace executable and Python-extension roots in their actual target userland.

    DT_NEEDED closure is delegated to the loader, including RPATH/RUNPATH,
    ld.so.cache and already loaded libraries. Arbitrary later dlopen calls
    cannot be inferred from ELF metadata and remain covered by real recipes.
    Only the common-build observation pass collects relocation errors while
    traversing further roots; every other caller fails on the first error.
    """
    prefix = Path(prefix).resolve(strict=True)
    evidence = _target_elf_inventory(prefix, selected, scope=scope)
    python = Path(evidence['python'])
    root = _elf_program(python)
    if not root or not root['dynamic'] or not root['interpreter']:
        raise RuntimeError('target Python has no dynamic ELF interpreter')
    environment = evidence['env']
    if scope is not None:
        environment = _private_os_tools()['private_library_environment'](scope, environment, prefix=prefix)
    certified = set()
    if loading_certificate is not None:
        if loading_certificate['roots'] or loading_certificate['bindings']:
            environment = verify_native_loading_certificate(prefix, loading_certificate,
                scope=scope, directory=_native_loading_directory(prefix))
        certified = {_native_loading_path(prefix, name, row['sha256']).resolve(strict=True)
                     for name, row in loading_certificate['roots'].items()}
    loader_probe = _elf_loader_missing if loader_probe is None else loader_probe
    def probe(program, *, extension=None):
        try:
            return loader_probe(root['interpreter'], program, environment,
                                       extension=extension, search_paths=True)
        except NativeELFRelocationError as exc:
            if relocation_errors is None:
                raise
            relocation_errors.append(str(exc))
            return exc.requirements
    observations = probe(python)
    seen = {python.resolve()}
    # Only target executables on the activated PATH are independent entrypoints.
    # A Conda sysroot may also contain foreign/toolchain-only executable data.
    paths = {Path(directory) for directory in environment['PATH'].split(os.pathsep)
             if Path(directory).is_absolute() and Path(directory).resolve().is_relative_to(prefix)}
    groups = dict(evidence['distributions'])
    if selected is None:
        groups['$target-bin'] = [str(path) for directory in sorted(paths) if directory.is_dir()
                                 for path in directory.iterdir() if path.is_file()]
    for name, files in sorted(groups.items()):
        roots = []
        owned = {Path(raw) for raw in files}
        with _template_operation('elf-package-inventory'):
            for raw in files:
                path = Path(raw)
                if (path.parent not in paths and not any(path.name.endswith(suffix)
                        for suffix in evidence['extension_suffixes'])):
                    continue
                if not path.is_absolute() or not path.is_file():
                    continue
                actual = path.resolve(strict=True)
                if actual in seen or not actual.is_relative_to(prefix):
                    continue
                row = _elf_program(actual)
                if row is None or not row['dynamic'] or row['abi'] != root['abi']:
                    seen.add(actual)
                    continue
                roots.append((path, row))
        for path, row in roots:
            actual = path.resolve(strict=True)
            if actual in seen:
                continue
            if row['interpreter'] and path.parent in paths:
                seen.add(actual)
                if Path(row['interpreter']).resolve() != Path(root['interpreter']).resolve():
                    raise RuntimeError('installed executable selects a different ELF interpreter: ' + str(path))
                observations.update(probe(path))
            elif row['kind'] == 3 and not row['interpreter']:
                initializers = _elf_python_initializers(path)
                if not initializers:
                    seen.add(actual)
                    continue
                if _native_extension_shadowed(prefix, path, initializers, evidence, owned, root['abi']):
                    continue
                seen.add(actual)
                if actual not in certified:
                    observations.update(probe(python, extension=path))
    return _private_os_tools()['scoped_native_requirements'](observations, scope)


def verify_native_python_headers(prefix):
    profile = _native_profile(prefix)
    return _native_requests(prefix, {('header', name) for name in profile['missing']}, profile=profile)


def common_native_identity(manifest):
    return hashlib.sha256(json.dumps({key: manifest[key] for key in
        ('artifacts', 'installed_before', 'installed_after')}, sort_keys=True,
        separators=(',', ':')).encode()).hexdigest()


def verify_common_native(prefix, env_hash, inventory, os_identity):
    scope = _environment_native_scope(env_hash)
    _private_os_tools()['install_private_activation'](prefix, scope)
    proof = {'schema': 1, 'os_identity': os_identity, 'inventory': inventory}
    directory = ROOT / 'environments'

    def committed(path):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise RuntimeError('unsafe native probe checkpoint')
        return path.is_file() and json.loads(path.read_bytes()) == proof

    requests = {}
    headers = directory / (env_hash + '.headers.json')
    if not committed(headers):
        requests = verify_native_python_headers(prefix)
        if not requests:
            _durable_json(headers, proof)
    elf = directory / (env_hash + '.elf.json')
    errors = []
    if not committed(elf):
        missing = verify_native_elf(prefix, scope=scope, relocation_errors=errors)
        for key, paths in missing.items():
            if key in requests and requests[key] != paths:
                raise RuntimeError('conflicting native observation identity')
            requests[key] = paths
        if not missing and not errors:
            _durable_json(elf, proof)
    return requests, errors


def build_common(inputs):
    for folder in ("environments", "logs", "task-provenance", "wheelhouse", "caches/pip", "caches/npm", "caches/pdm", "caches/pipx"):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    install_offline_apt_guard()
    if not CONDA.is_file():
        raise RuntimeError("pinned Miniconda installer did not complete")
    lock_path = ROOT / "conda-lock.json"
    if lock_path.is_symlink() or not lock_path.is_file():
        raise RuntimeError("pinned Conda lock is missing from the common build payload")
    lock_bytes = lock_path.read_bytes()
    lock = json.loads(lock_bytes)
    lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()
    if lock.get("schema") != 1 or lock.get("kind") != "swe-gym-lite-conda-image-lock":
        raise RuntimeError("unsupported pinned Conda lock")
    provenance_path = ROOT / "environment-cache-provenance.json"
    if provenance_path.is_symlink() or not provenance_path.is_file():
        raise RuntimeError("verified common archive provenance is missing")
    provenance = json.loads(provenance_path.read_bytes())
    if provenance.get("schema") != 1 or provenance.get("kind") != "verified-input-archives":
        raise RuntimeError("invalid common archive provenance")
    runpy.run_path(str(ROOT / 'os_packages.py'))['require_build_tools'](ROOT)
    native_requests = {}
    relocation_errors = []
    os_identity = common_native_identity(json.loads((ROOT / 'os-manifest.json').read_bytes()))
    def check_native(prefix, env_hash, inventory):
        requests, errors = verify_common_native(prefix, env_hash, inventory, os_identity)
        for error in errors:
            relocation_errors.append(error)
            print('SWE-Gym ELF ABI conflict: ' + error, flush=True)
        for key, paths in requests.items():
            if key in native_requests and native_requests[key] != paths:
                raise RuntimeError('conflicting native observation identity')
            native_requests[key] = paths
        return not requests and not errors
    for env_hash, record in sorted(inputs["environments"].items()):
        commands = locked_environment_script(env_hash, record, lock)
        recipe_proof = {"lock_sha256": lock_sha256, "transactions": len(lock["environments"][env_hash]["transactions"])}
        prefix = CONDA.parent.parent / "envs" / record["stored_name"]
        inventory_file = ROOT / "environments" / (env_hash + ".json")
        recipe_file = ROOT / "environments" / (env_hash + ".recipe.json")
        expected_proof = json.dumps(recipe_proof, sort_keys=True)
        if common_environment_ready(prefix, inventory_file, recipe_file, expected_proof):
            complete = check_native(prefix, env_hash, json.loads(inventory_file.read_bytes()))
            print(("SWE-Gym verified environment checkpoint: " if complete else
                   "SWE-Gym Conda checkpoint retained; native validation incomplete: ") + env_hash, flush=True)
            continue
        print("SWE-Gym environment " + env_hash + ": exact Conda lock transaction replay", flush=True)
        env = build_limits({**os.environ, "PATH": str(ROOT / "offline-bin") + ":" + os.environ["PATH"]})
        log = ROOT / "logs" / (env_hash + ".build.log")
        for attempt in range(1, 11):
            try:
                shell(commands, cwd=ROOT, env=env, log=log)
                break
            except RuntimeError as exc:
                observed = getattr(exc, 'native_observations', None)
                if observed is None:
                    observed = _native_diagnostics(str(exc))
                if observed and (prefix / 'bin/python').is_file():
                    requirements = _native_requests(prefix, observed, scope=_environment_native_scope(env_hash))
                    if requirements:
                        _native_report(requirements)
                # Retry only explicitly recognized transient transport failures;
                # do not hide missing packages, bad hashes or solver conflicts.
                transient = re.search(
                    r"IncompleteRead|Connection broken|Connection reset|ReadTimeout|"
                    r"ConnectTimeout|Timed out|ConnectionError|RemoteDisconnected|"
                    r"Temporary failure in name resolution|HTTP (?:429|50[0234])|"
                    r"SSLZeroReturnError|ChunkedEncodingError|Max retries exceeded",
                    str(exc), re.I)
                if not transient or attempt == 10:
                    raise
                print(f"SWE-Gym transient download error for {env_hash}; "
                      f"retry {attempt}/9 after backoff", flush=True)
                if prefix.is_symlink():
                    raise RuntimeError("untrusted partial Conda prefix") from exc
                if prefix.exists():
                    raise RuntimeError("transient Conda failure left an incomplete environment; "
                                       "preserving " + str(prefix) + " for inspection") from exc
                time.sleep(min(90, 3 * 2 ** min(attempt - 1, 5)))
        # Persist proof only after all official commands and the exact installed
        # package inventory succeeded. Atomic rename avoids torn JSON checkpoints.
        inventory = env_inventory(prefix)
        run("sync", "-f", str(prefix))
        _durable_json(inventory_file, inventory)
        _durable_json(recipe_file, recipe_proof)
        check_native(prefix, env_hash, inventory)
    # Missing libraries take precedence over the ABI decision, not over its
    # evidence. The broker acquires the signed closure and reruns the probes.
    # No complete template or ELF checkpoint is written for a rejected ABI.
    if native_requests:
        _native_report(native_requests)
    if relocation_errors:
        raise RuntimeError('unresolved ELF ABI conflicts (' + str(len(relocation_errors)) + '): ' + relocation_errors[0])
    # Task setup is performed only in disposable builder overlays. The common
    # image has never contained benchmark checkouts or source archives.
    validate_isolation()
    shell(["chmod -R a+rX " + shlex.quote(str(ROOT)), "chmod -R a+rX /opt/miniconda3"], cwd=ROOT)


def build_repo(inputs, repo):
    (ROOT / "repo.json").write_text(json.dumps({"repo": repo, "template_id": "swe-gym-lite/" + repo_name(repo)}))
    validate_isolation()


def validate_isolation():
    for path in (ROOT / "builder-mirrors", ROOT / "repos", ROOT / "incoming.git", ROOT / "task-sources",
                 Path("/opt/swe-gym-build"), Path("/testbed"), Path("/var/lib/gpt-trace-template-artifacts")):
        if path.exists() or path.is_symlink():
            raise RuntimeError("forbidden source/mirror payload in permanent image: " + str(path))
    if any(ROOT.rglob("*.git")):
        raise RuntimeError("Git object store in permanent common/repo payload")
    if (ROOT / "os-manifest.json").exists():
        verify_os_packages()
    return {"builder_mirrors": 0, "repo_mirrors": 0, "task_sources": 0, "checkouts": 0}


def verify_os_packages():
    tools = runpy.run_path(str(ROOT / "os_packages.py"))
    manifest = json.loads((ROOT / "os-manifest.json").read_text())
    if tools["installed"]() != manifest["installed_after"]:
        raise RuntimeError("build/task setup changed the exact frozen OS package inventory")
    tools['validate_private_libraries'](manifest)


def file_inventory(folder):
    records, digests = {}, {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            records[path.relative_to(folder).as_posix()] = {"link": os.readlink(path)}
        elif path.is_file():
            info = path.stat()
            identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if identity not in digests:
                sha = stream_digest(path)
                after = path.stat()
                if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != identity:
                    raise RuntimeError("file changed during inventory: " + str(path))
                digests[identity] = sha
            records[path.relative_to(folder).as_posix()] = {"sha256": digests[identity], "size": info.st_size}
    return records


CACHE_LINK_ROOTS = ("/opt/miniconda3", "/opt/swe-gym-lite/caches", "/usr/bin")
TEMPLATE_ARTIFACT_ROOT = Path("/var/lib/gpt-trace-template-artifacts")


def _wheel_files(value):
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



def _link_or_copy(source, destination):
    """Prefer same-filesystem hardlinks, but never fail solely on EXDEV."""
    try:
        os.link(source, destination)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        shutil.copyfile(source, destination)


def _cache_copy_ignore(directory, names):
    if Path(directory) == ROOT / "caches":
        return {"pip", "wheels", "pip-index"} & set(names)
    return set()


def _trusted_wheel_store(path):
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        return False
    return path == BUILDER_WHEEL_STORE or path.is_relative_to(TEMPLATE_ARTIFACT_ROOT)


def _materialize_cas_object(source, target, sha, size):
    if target.exists() or target.is_symlink():
        raise RuntimeError("task wheel destination already exists")
    _link_or_copy(source, target)
    if target.is_symlink() or not target.is_file() or target.stat().st_size != size or stream_digest(target) != sha:
        target.unlink(missing_ok=True)
        raise RuntimeError("materialized wheel CAS object differs")


def export_setup_cache(item, output):
    """Export task-only state while reusable download bytes stay shared."""
    def perform():
        verify_os_packages()
        receipts = _read_wheel_provenance(item)
        wheelhouse = ROOT / "wheelhouse" / item["instance_id"]
        if wheelhouse.is_symlink() or not wheelhouse.is_dir():
            raise RuntimeError("task wheelhouse is missing")
        wheels = {}
        for path in sorted(wheelhouse.iterdir()):
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("unexpected task wheelhouse entry")
            wheels[path.name] = {"sha256": stream_digest(path), "size": path.stat().st_size}
        wheels = _wheel_files(wheels)
        _bind_wheel_provenance(receipts, wheels)
        # Keep export staging on ROOT's filesystem. Hardlinks are cheap here;
        # _link_or_copy still handles /root/.local or unusual split mounts.
        with tempfile.TemporaryDirectory(prefix=".swegym-cache-", dir=ROOT) as temporary:
            folder = Path(temporary)
            shutil.copytree(ROOT / "caches", folder / "caches", symlinks=True,
                            copy_function=_link_or_copy, ignore=_cache_copy_ignore)
            shutil.copytree(ROOT / "task-provenance", folder / "task-provenance",
                            symlinks=True, copy_function=_link_or_copy)
            if (folder / "caches/pip").exists() or (folder / "caches/wheels").exists():
                raise RuntimeError("task setup cache contains excluded reusable download bytes")
            (folder / "wheel-files.json").write_text(json.dumps(wheels, sort_keys=True))
            local = Path("/root/.local")
            if local.exists():
                shutil.copytree(local, folder / "root-local", symlinks=True,
                                copy_function=_link_or_copy)
            (folder / "identity.json").write_text(json.dumps(
                {key: item[key] for key in ("instance_id", "repo", "base_commit", "env_hash")}))
            inventory = file_inventory(folder)
            output_path = Path(output)
            if output_path.is_symlink():
                raise RuntimeError("unsafe task setup-cache output")
            partial = output_path.with_name("." + output_path.name + ".partial")
            if partial.is_symlink():
                raise RuntimeError("unsafe task setup-cache partial output")
            partial.unlink(missing_ok=True)
            try:
                integrity = source_tools().pack(folder, partial, allowed_absolute_links=CACHE_LINK_ROOTS)
                os.replace(partial, output_path)
            finally:
                partial.unlink(missing_ok=True)
        return {**integrity, "files": inventory, "cache_format": 2, "wheel_files": wheels}
    return _timed(item, "warm_export_cache", perform)

def install_setup_cache(item, artifact):
    with tempfile.TemporaryDirectory(prefix="swegym-cache-") as temporary:
        folder = Path(temporary) / "payload"
        source_tools().extract(artifact["path"], folder, sha256=artifact["sha256"], size=artifact["size"],
                               allowed_absolute_links=CACHE_LINK_ROOTS)
        expected = {key: item[key] for key in ("instance_id", "repo", "base_commit", "env_hash")}
        if json.loads((folder / "identity.json").read_text()) != expected:
            raise RuntimeError("setup cache belongs to another task/base/environment")
        cache_format = artifact.get("cache_format", 1)
        if type(cache_format) is not int:
            raise RuntimeError("unsupported task setup cache format")
        if cache_format == 1:
            if set(path.name for path in folder.iterdir()) - {"caches", "wheelhouse", "task-provenance", "root-local", "identity.json"}:
                raise RuntimeError("unexpected legacy task setup cache payload")
            for name in ("caches", "wheelhouse", "task-provenance"):
                destination = ROOT / name
                if destination.exists():
                    shutil.rmtree(destination)
                shutil.move(folder / name, destination)
        elif cache_format == 2:
            if set(path.name for path in folder.iterdir()) - {"caches", "task-provenance", "root-local", "identity.json", "wheel-files.json"}:
                raise RuntimeError("unexpected task setup cache payload")
            wheels = _wheel_files(artifact.get("wheel_files"))
            embedded_pool = folder / "caches" / "wheels"
            if embedded_pool.exists() or embedded_pool.is_symlink():
                raise RuntimeError("content-addressed setup cache embeds duplicate wheel bytes")
            if json.loads((folder / "wheel-files.json").read_text()) != wheels:
                raise RuntimeError("task wheel manifest differs from trusted artifact metadata")
            _bind_wheel_provenance(_read_wheel_provenance(item, root=folder), wheels)
            wheel_store = Path(artifact.get("wheel_store", ""))
            if wheels and not _trusted_wheel_store(wheel_store):
                raise RuntimeError("trusted task wheel store is missing")
            for name in ("caches", "task-provenance"):
                destination = ROOT / name
                if destination.exists():
                    shutil.rmtree(destination)
                shutil.move(folder / name, destination)
            wheelhouse = ROOT / "wheelhouse"
            if wheelhouse.is_symlink():
                raise RuntimeError("untrusted task wheelhouse")
            if wheelhouse.exists():
                shutil.rmtree(wheelhouse)
            task_wheels = wheelhouse / item["instance_id"]
            task_wheels.mkdir(parents=True)
            pool = ROOT / "caches" / "wheels"
            if pool.is_symlink():
                raise RuntimeError("untrusted task wheel pool")
            pool.mkdir(parents=True, exist_ok=True)
            verified = {}
            for filename, record in wheels.items():
                sha, size = record["sha256"], record["size"]
                source = wheel_store / sha
                if sha not in verified:
                    if (source.is_symlink() or not source.is_file() or
                            source.stat().st_size != size or stream_digest(source) != sha):
                        raise RuntimeError("trusted wheel CAS object differs")
                    verified[sha] = size
                elif verified[sha] != size:
                    raise RuntimeError("wheel CAS size collision")
                target = task_wheels / filename
                _materialize_cas_object(source, target, sha, size)
                pooled = pool / sha
                if not pooled.exists():
                    _materialize_cas_object(source, pooled, sha, size)
                elif pooled.is_symlink() or not pooled.is_file() or pooled.stat().st_size != size or stream_digest(pooled) != sha:
                    raise RuntimeError("wheel CAS pool changed")
        else:
            raise RuntimeError("unsupported task setup cache format")
        if (folder / "root-local").exists():
            shutil.copytree(folder / "root-local", "/root/.local", dirs_exist_ok=True, symlinks=True)

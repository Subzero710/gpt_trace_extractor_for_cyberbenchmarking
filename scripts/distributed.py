#!/usr/bin/env python3
# GPT_TRACE_PERSISTENT_TEMPLATE_RESUME_V1
"""Historical operations dispatched exclusively by config/distributed.toml."""
from __future__ import annotations

import argparse
import base64
from collections import deque
import hashlib
import json
import os
import platform
import secrets
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import tarfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "shared"))
from gpt_trace_transport.operation_watch import HOST_PHASE_FD, HOST_PREFIX, OperationWatch
from gpt_trace_transport.wire import Endpoint, WireClient, token_value, TransportFailure, IdentityFailure, RemoteFailure, READ_ACTIONS, MAX_BODY

PROJECT = "gpt-trace-extractor"
VOLUMES = ("postgres_data", "browser_profile", "runner_state", "benchmark_sources")
CORE = ("postgres", "storage", "teacher-browser", "teacher-browser-tunnel", "kali-workstation-controller", "workstation-gateway")


def _distributed_operation_timeout():
    policy = ROOT / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned distributed operation timeout')
    with policy.open('rb') as stream:
        settings = tomllib.load(stream)['acquisition']
    seconds = settings['timeout_seconds']
    if type(seconds) is not int or not 1 <= seconds <= 180:
        raise RuntimeError('invalid versioned distributed operation timeout')
    return seconds


def run(arguments, *, capture=False, timeout=None):
    # Command arguments are never assembled from a shell string.
    if timeout is None:
        timeout = _distributed_operation_timeout()
    result = subprocess.run([str(x) for x in arguments], cwd=ROOT, check=True,
        text=True, capture_output=capture, timeout=timeout)
    return result.stdout.strip() if capture else ""


def json_command(arguments):
    return json.loads(run(arguments, capture=True, timeout=30))


def path_from_config(value):
    if not isinstance(value, (str, os.PathLike)) or not str(value):
        raise ValueError("an explicit deployment path is required")
    path = Path(value)
    path = path if path.is_absolute() else ROOT / path
    for parent in (path, *path.parents):
        if parent.is_symlink(): raise ValueError("symlink in distributed deployment path")
    return path



# Host identities stay outside versioned TOML. Broker traffic uses Cloudflare Tunnel HTTPS;
# no LAN IP, Cloudflare Access policy, or private CA is required.
DISTRIBUTED_ENV_FIELDS = {('deployment', 'role'): 'DIST_ROLE'}
OPTIONAL_ENV_FIELDS = {'DIST_BROKER_URL', 'DIST_BROKER_TUNNEL_TOKEN', 'DIST_BROKER_ADMIN_TOKEN', 'DIST_BROKER_CONTROLLER_TOKEN'}


def local_deployment_env():
    source = ROOT / '.env'
    if source.is_symlink() or not source.is_file():
        raise ValueError('missing/unsafe local .env; copy .env.example')
    if source.stat().st_mode & 0o077:
        raise ValueError('local .env carries service credentials and must be mode 0600')
    keys = set(DISTRIBUTED_ENV_FIELDS.values()) | OPTIONAL_ENV_FIELDS
    result = {}
    for line in source.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'): continue
        if line.startswith('export '): line = line[7:].lstrip()
        name, sep, value = line.partition('=')
        name = name.strip()
        if not sep or name not in keys: continue
        value = value.strip()
        if value[:1] in ("'", '"'):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError('invalid quoted .env field: ' + name)
            value = value[1:-1]
        else:
            value = value.split(' #', 1)[0].rstrip()
        if name in result: raise ValueError('duplicate .env field: ' + name)
        if len(value) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in value):
            raise ValueError('invalid .env field: ' + name)
        if value: result[name] = value
    return result


def broker_origin(value):
    from urllib.parse import urlsplit
    import ipaddress
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
        or parsed.query or parsed.fragment or parsed.path not in ('', '/')
        or parsed.port not in (None, 443)
        or not re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', parsed.hostname)
        or '.' not in parsed.hostname):
        raise ValueError('DIST_BROKER_URL must be an https://hostname origin')
    try: ipaddress.ip_address(parsed.hostname)
    except ValueError: pass
    else: raise ValueError('broker URL must be a DNS hostname, not an IP')
    return 'https://' + parsed.hostname.lower()


def config(role=None, *, credentials=True):
    source = ROOT / 'config/distributed.toml'
    if source.is_symlink(): raise ValueError('unsafe distributed configuration')
    cfg = tomllib.loads(source.read_text())
    required = {
        'deployment': {'role', 'control_id', 'execution_id'},
        'paths': {'base_image', 'broker_runtime_directory', 'storage_root'},
        'storage': set(VOLUMES),
    }
    if set(cfg) != set(required) or any(set(cfg[section]) != keys for section, keys in required.items()):
        raise ValueError('distributed.toml has missing or unknown fields')
    local = local_deployment_env()
    if cfg['deployment']['role'] != '':
        raise ValueError('tracked config cannot choose a physical host role')
    host_role = local.get('DIST_ROLE')
    if host_role not in {'execution','control'}: raise ValueError('DIST_ROLE must be control or execution')
    cfg['deployment']['role'] = host_role
    if role is not None and host_role != role: raise ValueError('operation belongs to another physical host role')
    deployment = cfg['deployment']
    for name in ('control_id','execution_id'):
        if not re.fullmatch(r'[a-zA-Z0-9-]{1,63}', deployment[name]):
            raise ValueError('invalid deployment identity')
    if deployment['control_id'] == deployment['execution_id']:
        raise ValueError('deployment identities must differ')
    cfg['paths'] = {key: path_from_config(value) for key,value in cfg['paths'].items()}
    if cfg['paths']['base_image'].suffix != '.qcow2': raise ValueError('explicit QCOW2 path required')
    if any(not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', value)
            for value in cfg['storage'].values()): raise ValueError('invalid Docker volume name')
    if len(set(cfg['storage'].values())) != len(VOLUMES): raise ValueError('duplicate Docker volumes')
    cfg['local'] = local
    if credentials:
        admin = token_value(local.get('DIST_BROKER_ADMIN_TOKEN', ''))
        controller = token_value(local.get('DIST_BROKER_CONTROLLER_TOKEN', ''))
        if secrets.compare_digest(admin, controller):
            raise ValueError('broker scopes must have different tokens')
        if host_role == 'control':
            broker_origin(local.get('DIST_BROKER_URL',''))
        elif not local.get('DIST_BROKER_TUNNEL_TOKEN'):
            raise ValueError('missing DIST_BROKER_TUNNEL_TOKEN on execution host')
    return cfg



def host(role, cfg, *, docker=True, build_tools=False):
    if platform.system() != "Linux" or sys.version_info < (3, 12): raise RuntimeError("Linux/Python >=3.12 required")
    release = Path("/etc/os-release").read_text()
    if not re.search(r'^ID=\"?ubuntu\"?$', release, re.M) or not re.search(r'^VERSION_ID=\"?26\.04\"?$', release, re.M):
        raise RuntimeError("deployment requires Ubuntu 26.04")
    if docker:
        commands = [["docker", "info", "--format", "{{.ServerVersion}}"]]
        if build_tools:
            commands.append(["docker", "compose", "version"])
            if role == "control":
                commands.append(["docker", "buildx", "version"])
        for command in commands:
            run(command, capture=True, timeout=30)
    if role == "execution":
        if os.geteuid() != 0: raise RuntimeError("execution host broker operations require root")
        if not os.access("/dev/kvm", os.R_OK | os.W_OK): raise RuntimeError("execution host KVM is unavailable")
        run(["virsh", "-c", "qemu:///system", "list", "--all"], capture=True, timeout=30)
        run(["nft", "list", "tables"], capture=True, timeout=30)
        image_directory = cfg["paths"]["base_image"].parent
        if (not image_directory.is_dir() or image_directory.is_symlink()):
            raise RuntimeError("configured Kali image directory must already exist as a dedicated mount")
        target = run(["findmnt", "-n", "-o", "TARGET", "-T", image_directory],
                     capture=True, timeout=10)
        device = run(["findmnt", "-n", "-o", "SOURCE", "-T", image_directory],
                     capture=True, timeout=10)
        filesystem = run(["findmnt", "-n", "-o", "FSTYPE", "-T", image_directory],
                         capture=True, timeout=10)
        options = run(["findmnt", "-n", "-o", "OPTIONS", "-T", image_directory],
                      capture=True, timeout=10)
        # The configured image directory itself is the storage boundary. Requiring
        # it to be the actual mount target prevents a missing data disk from
        # silently falling back to Ubuntu's root filesystem.
        if (Path(target).resolve() != image_directory.resolve() or
                not device.startswith("/dev/") or filesystem not in {"ext4", "xfs"} or
                "rw" not in options.split(",")):
            raise RuntimeError(
                "Kali image directory must be the dedicated writable local ext4/xfs mount target")


def environment(cfg):
    paths, local = cfg['paths'], cfg['local']
    origin = broker_origin(local['DIST_BROKER_URL'])
    values = {
        'COMPOSE_FILE': str(ROOT / 'compose.control.yaml'),
        'DIST_BROKER_ADMIN_TOKEN': token_value(local['DIST_BROKER_ADMIN_TOKEN']),
        'DIST_BROKER_CONTROLLER_TOKEN': token_value(local['DIST_BROKER_CONTROLLER_TOKEN']),
        'DIST_BROKER_URL': origin,
        'WORKSTATION_BROKER_TRANSPORT': 'https',
        'WORKSTATION_BROKER_URL': origin,
    }
    values.update({'DIST_VOLUME_' + key.upper(): name for key,name in cfg['storage'].items()})
    os.environ.update(values)


def broker(cfg, action, payload=None, *, local=False, timeout=None):
    if local:
        endpoint = Endpoint("unix", cfg["paths"]["broker_runtime_directory"] / "broker.sock")
    else:
        endpoint = Endpoint.from_env(Path("/unused-private-broker.sock"))
    client = WireClient(endpoint)
    result = client.request("deployment_probe" if action == "probe" and not local else action,
        payload if payload is not None else {}, token_value(cfg['local']['DIST_BROKER_ADMIN_TOKEN']), timeout=timeout)
    if action == "probe" and not local:
        limits = tomllib.loads((ROOT / "config/runner.toml").read_text())["workstation"]
        expected = hashlib.sha256(json.dumps(limits, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if result.get("project") != PROJECT or result.get("status") != "ok" or result.get("execution_id") != cfg["deployment"]["execution_id"] or result.get("workstation_sha256") != expected:
            raise RuntimeError("execution host identity/workstation configuration differs from control host; preserve attempts and reconcile explicitly")
    return result



def broker_operation(cfg, operation, args=None, *, local=False):
    policy = tomllib.loads((ROOT / "config/preparation.toml").read_text())["acquisition"]
    probe = policy["broker_read_timeout_seconds"]
    interval = policy["progress_interval_seconds"]
    if type(probe) is not int or type(interval) is not int or not 1 <= interval <= probe <= _distributed_operation_timeout():
        raise RuntimeError("invalid broker operation transport policy")
    operation_id = secrets.token_hex(16)
    query = {"operation": operation, "operation_id": operation_id}
    expected = {**query, "identity": {}}

    def verify(response):
        if any(response.get(key) != value for key, value in expected.items()):
            raise RuntimeError("broker deployment operation identity differs")

    lost = None
    try:
        accepted = broker(cfg, "begin_runtime", {**query, "args": args or {}}, local=local, timeout=probe)
    except IdentityFailure:
        raise
    except TransportFailure as exc:
        if isinstance(exc, RemoteFailure) and exc.status < 500:
            raise
        lost = exc
    else:
        verify(accepted)
        if accepted.get("state") != "accepted":
            raise RuntimeError("invalid deployment operation acknowledgement")

    while True:
        try:
            result = broker(cfg, "poll_runtime", query, local=local, timeout=probe)
        except TransportFailure as exc:
            raise RuntimeError(f"broker {operation} {operation_id} observation unavailable") from exc
        verify(result)
        state = result.get("state")
        if state == "complete" and isinstance(result.get("result"), dict):
            return result["result"]
        if state == "failed":
            raise RuntimeError(f"broker {operation} {operation_id} failed: {result.get('detail', '')}")
        if state != "pending":
            raise RuntimeError(f"broker {operation} {operation_id} outcome unconfirmed") from lost
        time.sleep(interval)


def compose(*arguments, capture=False, timeout=None):
    command = ["docker", "compose", "--profile", "runner", "--profile", "app-tunnels", "--profile", "benchmark-fetch", *arguments]
    return run(command, capture=capture, timeout=timeout)


def _compose_controls():
    budget = _distributed_operation_timeout()
    policy = tomllib.loads((ROOT / "config/preparation.toml").read_text())["compose"]
    probe = policy["status_timeout_seconds"]
    interval = policy["status_interval_seconds"]
    if (type(probe) is not int or type(interval) is not int
            or not 1 <= interval <= probe <= budget):
        raise RuntimeError("invalid versioned Compose status controls")
    return budget, probe, interval


def _compose_job_state(name, service, *, timeout):
    rows = json.loads(run(["docker", "container", "inspect", name], capture=True, timeout=timeout))
    if not isinstance(rows, list) or len(rows) != 1:
        raise RuntimeError("incomplete Compose job inspection")
    row = rows[0]
    if not isinstance(row, dict):
        raise RuntimeError("invalid Compose job inspection")
    configuration = row.get("Config")
    labels = configuration.get("Labels") if isinstance(configuration, dict) else None
    identity, state = row.get("Id"), row.get("State")
    if (row.get("Name") != "/" + name or not isinstance(identity, str)
            or re.fullmatch(r"[0-9a-f]{64}", identity) is None or not isinstance(labels, dict)
            or labels.get("com.docker.compose.project") != PROJECT
            or labels.get("com.docker.compose.service") != service
            or str(labels.get("com.docker.compose.oneoff", "")).lower() != "true"):
        raise RuntimeError("Compose job ownership differs")
    if not isinstance(state, dict) or not isinstance(state.get("Status"), str):
        raise RuntimeError("invalid Compose job state")
    return identity, state


def _reap_command(process, timeout):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=timeout)


def _reconcile_compose_job(name, service, expected, *, budget, probe, interval):
    identity, state = _compose_job_state(name, service, timeout=probe)
    if expected is not None and identity != expected:
        raise RuntimeError("Compose job identity changed before reconciliation")
    if state["Status"] in {"exited", "dead"}:
        return identity, state["Status"]
    if state["Status"] not in {"created", "running", "paused", "restarting", "removing"}:
        raise RuntimeError("unknown Compose job state during reconciliation")
    observation_error = None
    if state["Status"] != "removing":
        try:
            run(["docker", "container", "stop", "--time", str(probe), identity], capture=True, timeout=budget)
        except (OSError, subprocess.SubprocessError) as exc:
            observation_error = exc
    deadline = time.monotonic() + budget
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            observed, state = _compose_job_state(name, service, timeout=min(probe, remaining))
        except (OSError, subprocess.SubprocessError) as exc:
            observation_error = exc
        else:
            if observed != identity:
                raise RuntimeError("Compose job identity changed during reconciliation")
            if state["Status"] in {"exited", "dead"}:
                return identity, state["Status"]
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(interval, remaining))
    raise TimeoutError("Compose job stop remains unconfirmed") from observation_error


def _run_compose_job(service, *arguments, entrypoint=None, environment=(), doctor_scratch=False):
    budget, probe, interval = _compose_controls()
    name = f"{PROJECT}-{service}-{secrets.token_hex(16)}"
    options = ["--entrypoint", entrypoint] if entrypoint is not None else []
    for variable in environment:
        options.extend(("-e", variable))
    if doctor_scratch:
        # The deployed service keeps its noexec /tmp mount. A one-off doctor
        # process instead gets an isolated executable Docker-managed scratch
        # volume for tests that create temporary executable fixtures.
        options.extend(("--volume", "/var/tmp", "--env", "TMPDIR=/var/tmp"))
    identity = None
    terminal = False
    try:
        try:
            launched = compose("run", "--detach", "--no-deps", "--name", name, *options,
                               service, *arguments, capture=True, timeout=budget)
        except subprocess.TimeoutExpired:
            # Query the reserved name after transport loss without launching again.
            launched = None
        if launched is not None:
            if re.fullmatch(r"[0-9a-f]{64}", launched) is None:
                raise RuntimeError("invalid Compose launch identity")
            identity = launched
        observed, state = _compose_job_state(name, service, timeout=probe)
        if identity is not None and observed != identity:
            raise RuntimeError("Compose launch identity differs from Docker inspection")
        identity = observed
        logs = subprocess.Popen(["docker", "container", "logs", "--follow", identity],
                                cwd=ROOT, stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            while True:
                try:
                    status = state["Status"]
                    if status == "exited":
                        terminal = True
                        exit_code = state.get("ExitCode")
                        if type(exit_code) is not int:
                            raise RuntimeError("invalid Compose job exit status")
                        if logs.wait(timeout=probe) != 0:
                            raise RuntimeError("Docker did not finish delivering Compose job logs")
                        if exit_code != 0:
                            if doctor_scratch:
                                # Only the one-off container's anonymous scratch
                                # volume is removed, never the project's named volumes.
                                run(["docker", "container", "rm", "--volumes", identity],
                                    capture=True, timeout=probe)
                            raise subprocess.CalledProcessError(exit_code, [service, *arguments])
                        run(["docker", "container", "rm", *(["--volumes"] if doctor_scratch else []),
                             identity], capture=True, timeout=probe)
                        return
                    if status != "running":
                        raise RuntimeError("unexpected Compose job state: " + status)
                    if logs.poll() is not None and logs.returncode != 0:
                        raise RuntimeError("Docker log stream failed")
                    time.sleep(interval)
                    observed, state = _compose_job_state(name, service, timeout=probe)
                    if observed != identity:
                        raise RuntimeError("Compose job identity changed")
                except KeyboardInterrupt:
                    if state["Status"] == "running":
                        run(["docker", "container", "kill", "--signal=SIGINT", identity], timeout=probe)
                    raise
        finally:
            _reap_command(logs, probe)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        if not terminal:
            try:
                _reconcile_compose_job(name, service, identity, budget=budget, probe=probe, interval=interval)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as cleanup:
                raise RuntimeError(
                    f"Compose job {name} failed: {exc}; stop unconfirmed: {cleanup}; "
                    f"reconcile --compose-job {name}" + (f" --container-id {identity}" if identity else "")
                ) from exc
        raise RuntimeError(f"Compose job {name} failed: {exc}; container stop verified") from exc


class _BuildKitWatch:
    def __init__(self, limit):
        self.limit = limit
        self.vertices = {}
        self.statuses = {}
        self.completed = set()
        self.finished_statuses = set()
        self.idle_deadline = time.monotonic() + limit
        self.observed_vertex = False

    def feed(self, update):
        now = time.monotonic()
        for vertex in update.get("vertexes", ()):
            digest = vertex["digest"]
            if digest in self.completed:
                continue
            if vertex.get("completed"):
                active = self.vertices.get(digest)
                if active is not None:
                    name, started, budget = active
                    if started is not None and now - started >= budget:
                        raise TimeoutError("BuildKit operation exceeded its deadline: " + name)
                self.observed_vertex = True
                self.vertices.pop(digest, None)
                self.completed.add(digest)
                self.idle_deadline = now + self.limit
            elif vertex.get("started") and digest not in self.vertices:
                self.observed_vertex = True
                self.vertices[digest] = (vertex["name"], now, self.limit)
        for status in update.get("statuses", ()):
            key = (status["vertex"], status["id"])
            if key in self.finished_statuses:
                continue
            if status.get("completed"):
                active = self.statuses.get(key)
                if active is not None and now >= active[1]:
                    raise TimeoutError("BuildKit operation exceeded its deadline: " + active[0])
                self.statuses.pop(key, None)
                self.finished_statuses.add(key)
                self.idle_deadline = now + self.limit
            elif status.get("started") and key not in self.statuses:
                self.statuses[key] = (status.get("name") or status["id"], now + self.limit)
        children = {vertex for vertex, _ in self.statuses}
        for digest, (name, started, remaining) in self.vertices.items():
            if digest in children and started is not None:
                self.vertices[digest] = (name, None, remaining - (now - started))
            elif digest not in children and started is None:
                self.vertices[digest] = (name, now, remaining)

    def remaining(self):
        deadlines = [(started + budget, name) for name, started, budget in self.vertices.values()
                     if started is not None]
        deadlines.extend((deadline, name) for name, deadline in self.statuses.values())
        deadline, name = min(deadlines, default=(self.idle_deadline, "build startup or unregistered work"))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("BuildKit operation exceeded its deadline: " + name)
        return remaining


def _buildkit_controls():
    _, probe, interval = _compose_controls()
    source = ROOT / 'config/preparation.toml'
    if source.is_symlink() or not source.is_file():
        raise RuntimeError('missing versioned BuildKit step deadline')
    with source.open('rb') as stream:
        budget = tomllib.load(stream)['compose']['buildkit_step_timeout_seconds']
    if type(budget) is not int or budget < probe:
        raise RuntimeError('invalid versioned BuildKit step deadline')
    return budget, probe, interval


def _builder_dns_config(content, nameservers):
    import ipaddress
    addresses = list(dict.fromkeys(str(ipaddress.ip_address(value)) for value in nameservers))
    if not addresses or any(ipaddress.ip_address(value).is_loopback or ipaddress.ip_address(value).is_unspecified
                            for value in addresses):
        raise RuntimeError('fetch namespace does not expose usable DNS servers')
    original = tomllib.loads(content)
    previous = original.get('dns', {})
    if not isinstance(previous, dict):
        raise RuntimeError('invalid BuildKit DNS configuration')
    if previous.get('nameservers') == addresses:
        return content
    wanted = {**previous, 'nameservers': addresses}
    if any(not isinstance(value, list) or any(not isinstance(item, str) for item in value)
           for value in wanted.values()):
        raise RuntimeError('unsupported BuildKit DNS configuration')
    section = '[dns]\n' + ''.join(f'{key} = {json.dumps(value)}\n' for key, value in wanted.items())
    if 'dns' in original:
        # Replace only the DNS table; verify all unrelated TOML values survived.
        pattern = r'(?ms)^\s*\[dns\][ \t]*(?:#.*)?\n.*?(?=^[ \t]*\[|\Z)'
        updated, count = re.subn(pattern, lambda _match: '\n' + section, content)
        if count != 1:
            raise RuntimeError('BuildKit DNS table is not an explicit standalone table')
    else:
        updated = content.rstrip() + '\n\n' + section
    if tomllib.loads(updated) != {**original, 'dns': wanted}:
        raise RuntimeError('BuildKit DNS update would modify unrelated configuration')
    return updated


def configure_fetch_builder_dns(*, allow_change=True):
    # The builder and its network are provisioned externally. Reconcile only DNS
    # on that exact builder, including after a container recreation.
    sys.path.insert(0, str(ROOT / 'apps/workstation-broker/src'))
    from workstation_broker.fetch_egress import source_builder, source_network
    network, builder = source_network(), source_builder()
    limit = _distributed_operation_timeout()
    resolv = run(['ip', 'netns', 'exec', network, 'cat', '/etc/resolv.conf'], capture=True, timeout=limit)
    nameservers = [fields[1] for line in resolv.splitlines() if (fields := line.split())
                   and fields[0] == 'nameserver' and len(fields) >= 2]
    # Inspect the external builder's actual node rather than constructing a fixed node ID.
    description = run(['docker', 'buildx', 'inspect', '--bootstrap', builder], capture=True, timeout=limit)
    header, separator, nodes = description.partition('Nodes:')
    if not separator or not re.search(r'(?m)^Driver:\s*docker-container\s*$', header):
        raise RuntimeError('fetch builder must use the dedicated docker-container driver')
    node_names = re.findall(r'(?m)^Name:[ \t]+([^\s]+)', nodes)
    if len(node_names) != 1:
        raise RuntimeError('fetch builder must have exactly one local node')
    container = 'buildx_buildkit_' + node_names[0]
    info, = json.loads(run(['docker', 'inspect', container], capture=True, timeout=limit))
    if (info['Name'] != '/' + container or info['HostConfig']['NetworkMode'] != network
            or not info['State']['Running']):
        raise RuntimeError('fetch builder is not running on its dedicated network')
    argv = info['Args']
    config = '/etc/buildkit/buildkitd.toml'
    for i, arg in enumerate(argv):
        if arg == '--config':
            config = argv[i+1]
        elif arg.startswith('--config='):
            config = arg.partition('=')[2]
    if not config.startswith('/') or '..' in Path(config).parts:
        raise RuntimeError('invalid BuildKit daemon config path')
    target = info['Id']
    content = run(['docker', 'exec', target, 'sh', '-ec',
                   'if [ -e "$1" ]; then cat "$1"; fi', 'sh', config], capture=True, timeout=limit)
    updated = _builder_dns_config(content, nameservers)
    if updated == content:
        return nameservers
    if not allow_change:
        raise RuntimeError('fetch builder DNS changed while a preparation owns the build slot')
    subprocess.run(['docker', 'exec', '-i', target, 'sh', '-ec',
                    'mkdir -p "$(dirname "$1")"; tmp=$(mktemp "${1}.XXXXXX"); '
                    "trap 'rm -f \"$tmp\"' EXIT; cat > \"$tmp\"; chmod 600 \"$tmp\"; mv -f \"$tmp\" \"$1\"",
                    'sh', config], input=updated, text=True, check=True, timeout=limit)
    run(['docker', 'restart', target], timeout=limit)
    run(['docker', 'buildx', 'inspect', '--bootstrap', builder], capture=True, timeout=limit)
    return nameservers


def _buildkit_progress(update, completed_steps):
    # Dockerfile counts are reported by BuildKit itself, never inferred from
    # elapsed time or the number of internal BuildKit vertices.
    observed = None
    for row in update.get('vertexes', []):
        match = re.match(r'^\[\s*(\d+)/(\d+)\]\s*(.*)', row.get('name', ''))
        if match and row.get('started'):
            index, total = map(int, match.groups()[:2])
            if not 1 <= index <= total:
                raise RuntimeError('invalid BuildKit Dockerfile step count')
            if row.get('completed') and not row.get('error'):
                completed_steps.add(index)
            observed = len(completed_steps), total, match[3]
    return observed


def _run_buildkit(command, *, stdin=subprocess.DEVNULL, monitor=None, progress=None):
    budget, probe, interval = _buildkit_controls()
    with tempfile.NamedTemporaryFile(prefix="gpttrace-buildkit-", suffix=".log", delete=False) as raw:
        succeeded = False
        watch = _BuildKitWatch(budget)
        process = subprocess.Popen(command, cwd=ROOT, stdin=stdin, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        pending = b""
        diagnostic = {}
        failed_vertices = {}
        plain_tail = bytearray()
        last_progress = None
        completed_steps = set()
        try:
            while True:
                readable, _, _ = select.select([process.stdout], [], [], min(interval, watch.remaining()))
                if monitor is not None:
                    monitor()
                if not readable:
                    continue
                block = os.read(process.stdout.fileno(), 65536)
                if not block:
                    break
                raw.write(block)
                lines = (pending + block).split(b"\n")
                pending = lines.pop()
                if len(pending) > MAX_BODY or any(len(line) > MAX_BODY for line in lines):
                    raise RuntimeError("BuildKit progress frame exceeds size limit")
                for line in lines:
                    if line.startswith(b"{"):
                        update = json.loads(line)
                        watch.feed(update)
                        for row in update.get('logs', []):
                            tail = diagnostic.setdefault(row['vertex'], bytearray())
                            tail.extend(base64.b64decode(row['data'], validate=True))
                            del tail[:-4096]
                        for row in update.get('vertexes', []):
                            if row.get('error'):
                                failed_vertices[row['digest']] = row['error']
                            elif row.get('completed'):
                                diagnostic.pop(row['digest'], None)
                        if progress is not None:
                            observed = _buildkit_progress(update, completed_steps)
                            if observed is not None and observed != last_progress:
                                # A repeated extraction event can arrive after its
                                # vertex completed; never regress completed steps.
                                if last_progress is None or observed[0] >= last_progress[0]:
                                    progress(*observed)
                                    last_progress = observed
                    else:
                        plain_tail.extend(line + b'\n')
                        del plain_tail[:-4096]
                        print(line.decode(errors="replace"), flush=True)
            status = process.wait(timeout=min(probe, watch.remaining()))
            if status != 0:
                details = []
                for vertex, error in failed_vertices.items():
                    log = diagnostic.get(vertex, b'').decode('utf-8', 'replace')
                    details.extend(line.strip() for line in log.splitlines() if line.strip())
                    details.append(error)
                if not details:
                    details = plain_tail.decode('utf-8', 'replace').splitlines()
                detail = '\n'.join(dict.fromkeys(details))[-2200:]
                raise RuntimeError(f'BuildKit exit {status}: {detail}' if detail else f'BuildKit exit {status}')
            if pending or not watch.observed_vertex or watch.vertices or watch.statuses:
                raise RuntimeError("BuildKit exited without settling its build operations")
            succeeded = True
        except BaseException as exc:
            raw.flush()
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGINT)
                    process.wait(timeout=probe)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    _reap_command(process, probe)
            raise RuntimeError(f"BuildKit operation failed; log {raw.name}: {exc}") from exc
        finally:
            process.stdout.close()
            if succeeded:
                Path(raw.name).unlink()


def _build_compose_services(builder, services):
    budget, _, _ = _compose_controls()
    plan = compose("build", "--print", *services, capture=True, timeout=budget)
    if not set(services) <= set(json.loads(plan)["target"]):
        raise RuntimeError("Compose Bake plan does not cover the requested services")
    command = ["docker", "buildx", "bake", "--builder", builder, "--file", "-", "--progress", "rawjson",
               "--load", *services]
    with tempfile.TemporaryFile() as specification:
        specification.write(plan.encode())
        specification.seek(0)
        _run_buildkit(command, stdin=specification)


def _compose_service_order(requested):
    manifest = json.loads((ROOT / "compose.control.yaml").read_text())
    if manifest["name"] != PROJECT:
        raise RuntimeError("unexpected Compose deployment identity")
    services = manifest["services"]
    pending, ordered = set(), {}

    def visit(name):
        if name in pending:
            raise RuntimeError("cyclic Compose service dependency: " + name)
        if name in ordered:
            return
        pending.add(name)
        for dependency in services[name].get("depends_on", {}):
            visit(dependency)
        pending.remove(name)
        ordered[name] = None

    for name in requested:
        visit(name)
    return ordered.keys()


def _wait_compose_service(service, *, budget, probe_timeout, interval):
    deadline = time.monotonic() + budget

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError("Compose service readiness expired: " + service)
        return seconds

    while True:
        ids = compose("ps", "--all", "--quiet", service, capture=True,
                      timeout=min(probe_timeout, remaining())).splitlines()
        if any(re.fullmatch(r"[0-9a-f]{12,64}", identity) is None for identity in ids):
            raise RuntimeError("invalid Compose container identity for " + service)
        if ids:
            inspected = json.loads(run(["docker", "container", "inspect", *ids], capture=True,
                                       timeout=min(probe_timeout, remaining())))
            if len(inspected) != len(ids):
                raise RuntimeError("incomplete Compose service observation for " + service)
            owned = []
            for identity, container in zip(ids, inspected):
                labels = container["Config"]["Labels"]
                if (not container["Id"].startswith(identity)
                        or labels.get("com.docker.compose.project") != PROJECT
                        or labels.get("com.docker.compose.service") != service):
                    raise RuntimeError("Compose container ownership differs for " + service)
                if labels.get("com.docker.compose.oneoff", "").lower() != "true":
                    owned.append(container["State"])
            if len(owned) > 1:
                raise RuntimeError("multiple Compose containers own service " + service)
            if owned:
                state = owned[0]
                health = state.get("Health")
                if state["Status"] in {"dead", "exited"} or (health and health["Status"] == "unhealthy"):
                    raise RuntimeError("Compose service failed to become healthy: " + service)
                if state["Status"] == "running" and (health is None or health["Status"] == "healthy"):
                    remaining()
                    return
        time.sleep(min(interval, remaining()))


def _start_compose_services(services):
    budget, probe, interval = _compose_controls()
    for service in _compose_service_order(services):
        compose("up", "--detach", "--no-deps", "--no-build", service, timeout=budget)
        _wait_compose_service(service, budget=budget, probe_timeout=probe, interval=interval)


def verify_storage(cfg):
    root = cfg["paths"]["storage_root"]
    if not root.is_dir(): raise RuntimeError("control-plane storage root is missing")
    resolved = {}
    for logical, name in cfg["storage"].items():
        values = json_command(["docker", "volume", "inspect", name])
        if len(values) != 1: raise RuntimeError("ambiguous Docker volume")
        volume = values[0]
        device = volume.get("Options", {}).get("device") if isinstance(volume.get("Options"), dict) else None
        actual = Path(device if device else volume["Mountpoint"]).resolve(strict=True)
        if not actual.is_relative_to(root.resolve(strict=True)):
            raise RuntimeError(f"{logical} storage is outside configured control host storage root; migrate from a verified cold backup")
        if actual == root.resolve(strict=True) or not actual.is_dir():
            raise RuntimeError("volume needs a dedicated directory under the storage root")
        resolved[logical] = actual
    paths = list(resolved.values())
    if any(left == right or left.is_relative_to(right) or right.is_relative_to(left)
           for index, left in enumerate(paths) for right in paths[index+1:]):
        raise RuntimeError("persistent volumes overlap physically")
    return resolved


def init_storage(cfg):
    if os.geteuid() != 0: raise RuntimeError("initializing bind-backed volumes requires root")
    root = cfg["paths"]["storage_root"]
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for logical, name in cfg["storage"].items():
        listed = run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines()
        if name in listed:
            # Existing volumes are inspected, never overwritten or relabeled.
            continue
        directory = root / logical
        if directory.exists() and any(directory.iterdir()): raise RuntimeError("refusing to adopt nonempty storage without a volume")
        directory.mkdir(mode=0o700, exist_ok=True)
        run(["docker", "volume", "create", "--driver", "local", "--label", "io.gpttrace.project=" + PROJECT,
             "--opt", "type=none", "--opt", "o=bind", "--opt", "device=" + str(directory), name])
    verify_storage(cfg)


def assert_stopped(project=PROJECT):
    running = run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + project], capture=True)
    if running: raise RuntimeError("cold backup/restore requires every project container stopped")


def file_sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""): digest.update(chunk)
    return digest.hexdigest()


def backup(directory):
    if os.geteuid() != 0: raise RuntimeError("cold Docker volume backup requires root")
    directory = path_from_config(directory)
    if directory.exists(): raise RuntimeError("backup destination must be new")
    # Render the original single-host Compose layout explicitly.
    rendered = json_command(["docker", "compose", "-f", str(ROOT / "compose.yaml"), "--profile", "runner", "config", "--format", "json"])
    assert_stopped(rendered["name"])
    directory.mkdir(mode=0o700, parents=True)
    records = {}
    for logical in VOLUMES:
        name = rendered["volumes"][logical]["name"]
        inspected = json_command(["docker", "volume", "inspect", name])[0]
        options = inspected.get("Options") or {}
        source = Path(options.get("device") or inspected["Mountpoint"]).resolve(strict=True)
        if not source.is_dir(): raise RuntimeError("volume mountpoint is not a directory")
        archive = directory / (logical + ".tar")
        with tarfile.open(archive, "w") as output:
            output.add(source, arcname=".", recursive=True)
        records[logical] = {"sha256": file_sha(archive), "size": archive.stat().st_size, "docker_name": name}
    with tarfile.open(directory / "local-secrets.tar", "w") as output:
        for name in (".env", ".secrets", "config/runner.toml"):
            path = ROOT / name
            if path.is_symlink() or not path.exists(): raise RuntimeError("missing/unsafe deployment identity source: " + name)
            output.add(path, arcname=name)
    records["local-secrets"] = {"sha256": file_sha(directory / "local-secrets.tar"),
                                "size": (directory / "local-secrets.tar").stat().st_size}
    for path in directory.iterdir(): path.chmod(0o600)
    (directory / "manifest.json").write_text(json.dumps({"schema": 1, "cold": True, "files": records}, indent=2) + "\n")
    (directory / "manifest.json").chmod(0o600)
    print("Backup complete; manifest SHA256: " + file_sha(directory / "manifest.json"))


def restore(cfg, directory):
    if os.geteuid() != 0: raise RuntimeError("cold restore requires root")
    assert_stopped()
    directory = path_from_config(directory)
    manifest = json.loads((directory / "manifest.json").read_text())
    if manifest.get("schema") != 1 or manifest.get("cold") is not True or set(manifest["files"]) != {*VOLUMES, "local-secrets"}:
        raise RuntimeError("unsupported or incomplete cold backup")
    # Hash and validate every archive before writing the first byte to a volume.
    for logical, record in manifest["files"].items():
        path = directory / (logical + ".tar")
        if path.is_symlink() or path.stat().st_size != record["size"] or file_sha(path) != record["sha256"]:
            raise RuntimeError("backup archive integrity mismatch: " + logical)
        with tarfile.open(path) as archive:
            for member in archive:
                name = Path(member.name)
                if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                    raise RuntimeError("unsafe backup member")
                if member.issym() or member.islnk():
                    if Path(member.linkname).is_absolute() or ".." in Path(member.linkname).parts:
                        raise RuntimeError("unsafe backup link")
    init_storage(cfg)
    targets = verify_storage(cfg)
    for logical in VOLUMES:
        target = targets[logical]
        if any(target.iterdir()): raise RuntimeError("restore never overwrites a nonempty volume")
    for logical in VOLUMES:
        with tarfile.open(directory / (logical + ".tar")) as archive:
            archive.extractall(targets[logical], filter="data")
    print("Cold volumes restored. Original archives and local-secrets.tar are retained; no service was started.")



def broker_read_resilient(cfg, action, payload=None, *, outage_seconds=None, quiet=False):
    """Only idempotent protocol reads may retry unavailable server outcomes.

    Authentication/identity failures and HTTP 4xx are never retried. HTTP
    server failures and transport failures are bounded by versioned policy.
    Mutating operations require explicit reconciliation, never replay.
    """
    if action not in READ_ACTIONS:
        raise ValueError('resilient broker calls require a declared read-only action')
    controls_path = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
    if controls_path.is_symlink() or not controls_path.is_file():
        raise RuntimeError('missing versioned broker monitoring policy')
    with controls_path.open('rb') as handle:
        controls = tomllib.load(handle).get('acquisition')
    if not isinstance(controls, dict):
        raise RuntimeError('invalid broker monitoring policy')
    request_limit = controls.get('broker_read_timeout_seconds')
    report_interval = controls.get('broker_outage_report_seconds')
    deadline = controls.get('broker_outage_timeout_seconds') if outage_seconds is None else outage_seconds
    if (type(request_limit) is not int or request_limit < 1
            or type(report_interval) is not int or report_interval < 1
            or type(deadline) not in (int, float) or deadline <= 0
            or report_interval >= deadline):
        raise RuntimeError('invalid configured broker monitoring timeouts')
    started = time.monotonic()
    last_report = started
    retries = 0
    last_error = ''
    while True:
        elapsed = time.monotonic() - started
        remaining = deadline - elapsed
        if remaining <= 0:
            raise RuntimeError('broker read link unavailable for %.0f seconds during %s '
                               '(last error: %s); preparation outcome unconfirmed; '
                               'state and workers retained; rerun the explicit fetch '
                               'only after checking broker health' %
                               (elapsed, action, last_error))
        try:
            result = broker(cfg, action, payload, timeout=min(request_limit,remaining))
        except (TransportFailure, RemoteFailure) as exc:
            if isinstance(exc, IdentityFailure):
                raise
            if isinstance(exc, RemoteFailure) and not 500 <= exc.status <= 599:
                raise
            last_error = ('HTTP ' + str(exc.status) if isinstance(exc, RemoteFailure)
                          else type(exc).__name__ + ': ' + str(exc))
            elapsed = time.monotonic() - started
            if not quiet and (retries == 0 or elapsed - (last_report-started) >= report_interval):
                print('[broker] connexion interrompue pendant %.0fs | requête %s '
                      '| essai %s | %s | aucune VM relancée' %
                      (elapsed, action, retries+1, last_error), flush=True)
                last_report = time.monotonic()
            retries += 1
            remaining = deadline - (time.monotonic() - started)
            if remaining <= 0:
                continue
            time.sleep(min(remaining, request_limit, 2**min(retries,5)))
        else:
            if retries and not quiet:
                print('[broker] connexion rétablie après %.0fs | %s | %s essais' %
                      (time.monotonic()-started, action, retries), flush=True)
            return result


def retryable_preparation_error(error):
    """Errors which are safe to ask the execution host to retry if its pool is empty."""
    return (
        isinstance(error, str)
        and (
            (
                error.startswith("PermissionError: [Errno 13] Permission denied:")
                and "/.venv-workstation-broker/bin/python" in error
            )
            or error.startswith(
                "RuntimeError: trusted system Python for dependency fetch is unavailable"
            )
            or error.startswith(
                "RuntimeError: trusted system Python path is writable by a non-root principal"
            )
            or error.startswith(
                "RuntimeError: trusted system Python cannot import pip required by dependency fetch"
            )
        )
    )


def doctor_tests(role):
    """Run every maintained automated test suite on the host that owns it."""
    from host_requirements import verify_host_requirements
    if not verify_host_requirements(
        role=role,
        require_root=role == "execution",
        golden_build=role == "execution",
    ):
        raise RuntimeError(role + " host prerequisites failed")
    if role == "control":
        for service in ("runner", "storage", "workstation-gateway", "kali-workstation-controller"):
            _run_compose_job(service, "-m", "pytest", "-q", entrypoint="python",
                             doctor_scratch=True)
        compose("exec", "-T", "teacher-browser", "python3", "-m", "unittest",
                "discover", "-s", "/opt/gpt-trace-browser/tests",
                "-p", "test_*.py", "-v")
        return
    if role == "execution":
        broker_python = ROOT / ".venv-workstation-broker/bin/python"
        distributed_python = ROOT / ".venv-execution-tests/bin/python"
        for python in (broker_python, distributed_python):
            if not python.is_file():
                raise RuntimeError("execution test environment is missing; run make build")
        run([broker_python, "-B", "-m", "pytest", "-q",
             str(ROOT / "apps/workstation-broker/tests")], timeout=1800)
        run([distributed_python, "-B", "-m", "pytest", "-q",
             str(ROOT / "tests/distributed")], timeout=1800)
        return
    raise ValueError("unknown doctor test role")


class _FetchBar:
    """One terminal line using observed broker bytes and completed work only.

    Byte throughput is the aggregate number of actual received bytes over the
    latest window of broker observations, NOT a whole-fetch average or an ETA.
    The window spans two configured worker publication intervals so that the
    worker's throttled snapshots cannot produce spurious zero-speed pulses.
    """
    def __init__(self, stream=None, *, window_seconds=None):
        self.stream = sys.stdout if stream is None else stream
        self.tty = bool(getattr(self.stream, 'isatty', lambda: False)())
        if window_seconds is None:
            # Read versioned progress controls beside the actual module, not the
            # mutable deployment ROOT used for state and test fixtures.
            policy = Path(__file__).resolve().parents[1] / 'config/preparation.toml'
            if policy.is_symlink() or not policy.is_file():
                raise RuntimeError('missing versioned fetch progress controls')
            with policy.open('rb') as handle:
                seconds = tomllib.load(handle)['acquisition']['progress_interval_seconds']
            if type(seconds) is not int or seconds < 1:
                raise RuntimeError('invalid versioned fetch progress interval')
            window_seconds = seconds * 2
        if (type(window_seconds) not in (int, float) or not 0 < window_seconds < float('inf')):
            raise ValueError('invalid fetch rate measurement window')
        self.window_seconds = window_seconds
        self.reset()

    def reset(self):
        if getattr(self,'_rendered_volume',None) is not None and self.tty:
            self.stream.write('\r\x1b[2K\x1b[1A\r\x1b[2K')
            self.stream.flush()
        self._rendered_volume = None
        self.last = None
        self.previous = None
        self.observed_stage = None
        self.observed_epoch = None
        self.observed_unit = None
        self.volume_line = None
        self.observed_operation = None
        self.stage_started = None
        self.byte_samples = deque()
        self.work_samples = deque()
        self.stage_has_transfer = False

    @staticmethod
    def _rate(samples):
        if len(samples) < 2:
            return 0.0
        elapsed = samples[-1][0] - samples[0][0]
        return ((samples[-1][1] - samples[0][1]) / elapsed
                if elapsed > 0 else 0.0)

    def _observe(self, progress, now):
        stage, operation = progress['stage'], progress['operation_id']
        network, pip = progress['network_bytes'], progress['pip_bytes']
        done = progress['completed']
        if (any(type(value) is not int or value < 0 for value in (network, pip))
                or done is not None and (type(done) is not int or done < 0)):
            raise RuntimeError('invalid fetch transfer or work counters')
        if self.observed_operation is not None and operation != self.observed_operation:
            raise RuntimeError('fetch progress changed operation without an attempt reset')
        epoch = progress.get('stage_epoch')
        if (stage,epoch,progress['unit']) != (self.observed_stage,self.observed_epoch,self.observed_unit):
            self.observed_stage = stage
            self.observed_epoch = epoch
            self.observed_unit = progress['unit']
            self.stage_started = now
            self.byte_samples.clear()
            self.work_samples.clear()
            self.stage_has_transfer = False
        self.observed_operation = operation
        received = progress['rx_bytes'] if progress['schema']==2 else network+pip
        # Once a stage has displayed download throughput, keep that metric
        # visible even when a burst finishes or pip_active returns to zero.
        self.stage_has_transfer |= received > 0 or progress['pip_active'] > 0
        # A byte-counter reset invalidates the old sampling window rather than
        # manufacturing positive throughput from a discontinuous counter.
        if self.byte_samples and received < self.byte_samples[-1][1]:
            self.byte_samples.clear()
        self.byte_samples.append((now, received))
        if done is not None:
            if self.work_samples and done < self.work_samples[-1][1]:
                if progress['unit'] != 'bytes':
                    raise RuntimeError('fetch completed-work counter went backwards')
                self.work_samples.clear()
            self.work_samples.append((now, done))
        while self.byte_samples and now - self.byte_samples[0][0] > self.window_seconds:
            self.byte_samples.popleft()
        # A per-minute rate is measured over the trailing minute. Using the
        # shorter byte-transfer window made bursty recipe completions swing
        # between zero and extreme extrapolated rates every few seconds.
        while self.work_samples and now - self.work_samples[0][0] > 60:
            self.work_samples.popleft()

    def update(self, phase, progress=None):
        now = time.monotonic()
        if progress is not None:
            if (not isinstance(progress, dict) or progress.get('schema') not in (1,2)
                    or not isinstance(progress.get('stage'), str)):
                raise RuntimeError('invalid broker progress record')
            if phase not in ('failed', 'interrupted', 'canceled'):
                self._observe(progress, now)
            self.last = progress
        elif self.last is not None and phase not in ('validating', 'failed', 'interrupted', 'canceled'):
            # A missed broker snapshot is still an observation of no new bytes.
            self._observe(self.last, now)
        if phase == 'validating' and progress is None:
            stage, completed, total, unit = 'Validation finale', None, None, ''
        elif phase in ('failed', 'interrupted', 'canceled'):
            stage, completed, total, unit = 'Préparation interrompue', None, None, ''
        elif self.last is not None:
            stage = self.last['stage']
            completed, total = self.last['completed'], self.last['total']
            unit = self.last['unit']
        else:
            stage, completed, total, unit = 'Préparation', None, None, ''
        if type(completed) is int and type(total) is int and total > 0:
            proportion = min(1.0, completed / total)
            label = (f'{completed / 1024**3:.3f}/{total / 1024**3:.3f} GiB ({100 * proportion:.1f}%)'
                     if unit == 'bytes' else f'{completed}/{total} {unit} ({100 * proportion:.1f}%)')
            filled = int(24 * proportion)
            if self.last is not None and self.last.get('details') and (phase == 'validating' or 'tailles à découvrir' in self.last['details']):
                label += ' | '+self.last['details']
        elif type(completed) is int and total == 0:
            label = '0/0 GiB (100%)' if unit == 'bytes' else f'{completed}/0 {unit}'
            filled = 24
        else:
            label = f'{completed} {unit}' if completed is not None else ''
            details = self.last.get('details','') if self.last and phase not in ('failed','interrupted','canceled') else ''
            label = ' | '.join(part for part in (label,details) if part)
            filled = 0

        metric = ''
        suffix = ''
        activity = ''
        if self.last is not None and phase not in ('validating', 'failed', 'interrupted', 'canceled'):
            transferred = (self.last['rx_bytes'] if self.last['schema']==2 else
                           self.last['network_bytes'] + self.last['pip_bytes'])
            bytes_per_second = max(0.0, self._rate(self.byte_samples))
            units_per_minute = max(0.0, self._rate(self.work_samples) * 60)
            # These are different quantities, never interchangeable rates.
            # Show both independently when a stage produces work AND downloads.
            if self.stage_has_transfer:
                metric += f' | {bytes_per_second / 1048576:.2f} MiB/s'
            if completed is not None and unit and unit != 'bytes':
                metric += f' | {units_per_minute:.1f} {unit}/min'
            if self.last['pip_active']:
                activity = f" | {self.last['pip_active']} pip actifs"
            if transferred:
                suffix = f' | {transferred / 1048576:.1f} MiB reçus'
        if not metric and self.stage_started is not None and phase not in ('failed', 'interrupted', 'canceled') and (phase != 'validating' or progress is not None):
            elapsed = max(0, int(now - self.stage_started))
            metric = f' | {elapsed // 60}m{elapsed % 60:02d}s écoulées'

        # On narrow terminals, shorten duplicated labels and the optional
        # received-volume suffix before sacrificing either rate's units.
        width = 24
        if self.tty:
            columns = shutil.get_terminal_size((100, 24)).columns
            available = max(1, columns - 1)
            def bar_capacity():
                return available - len(f'fetch | {stage} [] {label}{metric}{suffix}{activity}')
            if bar_capacity() < 2:
                activity = ''
            if bar_capacity() < 2 and type(completed) is int and type(total) is int and total > 0 and unit and unit != 'bytes':
                # The work-rate metric already identifies the unit.
                label = f'{completed}/{total} ({100 * min(1.0, completed / total):.1f}%)'
            if bar_capacity() < 2:
                suffix = suffix.removesuffix(' reçus')
            if bar_capacity() < 2:
                suffix = ''
            if bar_capacity() < 2 and type(completed) is int and type(total) is int and unit != 'bytes':
                label = f'{completed}/{total}'
            width = min(24, max(2, bar_capacity()))
            if type(total) is int and total > 0 and type(completed) is int:
                filled = min(width, int(width * min(1.0, completed / total)))
            else:
                filled = width if total == 0 and type(completed) is int else 0
        bar = '[' + '#' * filled + '-' * (width - filled) + ']' if total is not None and completed is not None else ''
        text = f'fetch | {stage} ' + ' '.join(part for part in (bar,label) if part) + metric + suffix + activity
        text = text.rstrip()
        if self.last is not None and 'volume' in self.last:
            volume = self.last['volume']
            known,acquired = volume['identified_bytes'],volume['acquired_bytes']
            scope = 'total' if volume['complete'] else 'identifié (SHA-256)'
            self.volume_line = f'fetch | {scope}: {known/1024**3:.3f} GiB | acquis {acquired/1024**3:.3f} | restant {(known-acquired)/1024**3:.3f} GiB'

        if self.tty:
            text = text[:max(1, columns - 1)]
            if self.volume_line is not None:
                volume_line = self.volume_line[:max(1,columns-1)]
                if (text,volume_line) != (self.previous,getattr(self,'_rendered_volume',None)):
                    prefix = '\x1b[1A' if getattr(self,'_rendered_volume',None) is not None else ''
                    self.stream.write(prefix+'\r\x1b[2K'+volume_line+'\n\r\x1b[2K'+text)
                    self.stream.flush()
                    self._rendered_volume=volume_line
            elif text != self.previous:
                self.stream.write('\r\x1b[2K' + text)
                self.stream.flush()
        self.previous = text

    def finish(self, success):
        label = 'TERMINÉ' if success else 'ÉCHEC — journal de préparation conservé sur Fossil'
        text = (self.previous + ' | ' if self.previous else 'fetch | ') + label
        if self.tty:
            columns = shutil.get_terminal_size((100, 24)).columns
            if len(text) >= columns:
                text = 'fetch | ' + label
            self.stream.write('\r\x1b[2K' + text + '\n')
        else:
            if self.volume_line is not None:
                self.stream.write(self.volume_line+'\n')
            self.stream.write(text + '\n')
        self.stream.flush()


def _record_fetch_failure(exc):
    """Retain the complete local traceback alongside the terminal diagnostic."""
    import traceback
    directory = ROOT/'state'/'distributed'
    if directory.is_symlink():
        raise RuntimeError('untrusted fetch diagnostics directory')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory/'fetch-failures.log'
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(handle, 'a', encoding='utf-8') as out:
            out.write(''.join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
            out.write('\n')
    except BaseException:
        raise

def _fetch_failure_detail(status):
    import base64
    record=status.get('live_log')
    lines=[]
    if isinstance(record,dict) and isinstance(record.get('content_b64'),str):
        raw=base64.b64decode(record['content_b64'],validate=True).decode('utf-8','replace')
        lines=[''.join(ch for ch in line if ch.isprintable()) for line in raw.splitlines()]
    failures=[line for line in lines if line.startswith('[pool] FAILED;')]
    errors=[line for line in lines if line.startswith(('E: ','Error: '))]
    stage=status.get('progress')
    phase=stage.get('stage') if isinstance(stage,dict) else status.get('phase')
    cause=str(status.get('error'))
    if failures and cause.startswith('CalledProcessError:'):
        cause=failures[-1].split('automatic cleanup:',1)[-1].strip()
    # APT stderr often carries the only package-specific reason. Retain the
    # latest unique diagnostic lines without dumping command arguments/tracebacks.
    if 'metadata guest QEMU' in cause:
        errors = [line for line in lines if re.match(r'^qemu-system-[^: ]+:', line)]
        detail = '\n'.join(dict.fromkeys(errors[-12:]))
    else:
        if 'APT' in str(phase) or 'APT simulation diagnostic:' in '\n'.join(lines):
            removals = []
            collecting = False
            for line in lines:
                if line == 'The following packages will be REMOVED:':
                    collecting = True
                    removals = [line]
                elif collecting and line.startswith(' '):
                    removals.append(line)
                elif collecting:
                    collecting = False
            detail = '\n'.join(line for line in dict.fromkeys([*removals, *errors[-12:]])
                               if line not in cause.splitlines())
        else:
            detail = ''
    return str(phase)+': '+cause+('\n'+detail if detail else '')


def _require_remote_storage(status):
    capacity = status.get('storage_capacity')
    if (not isinstance(capacity, dict)
            or set(capacity) != {'path', 'free_bytes', 'minimum_bytes'}
            or not isinstance(capacity['path'], str)
            or not Path(capacity['path']).is_absolute()
            or type(capacity['free_bytes']) is not int or capacity['free_bytes'] < 0
            or type(capacity['minimum_bytes']) is not int or capacity['minimum_bytes'] <= 0):
        raise RuntimeError('missing or invalid execution host storage capacity proof')
    free, minimum = capacity['free_bytes'], capacity['minimum_bytes']
    if free < minimum:
        raise RuntimeError('host free-space safety margin reached before benchmark acquisition: '
            f"{free} < {minimum} bytes on {capacity['path']}")
    print(f'fetch | stockage hôte d’exécution : {free / 1024**3:.3f} GiB libres '
          f'| minimum {minimum / 1024**3:.3f} GiB', flush=True)


def preparation_fetch(cfg, *, fetch_source=None):
    """Only explicit Lite fetch triggers a job; reads rediscover lost responses."""
    from gpt_trace_transport.local_templates import pool_contract, atomic_json
    view = _FetchBar()
    broker_read_resilient(cfg, "probe", quiet=True)
    identified = broker_read_resilient(cfg, "template_preparation_probe", {"source_contract": pool_contract(ROOT)}, quiet=True)
    operation_id = identified.get("operation_id")
    deployment = {key: cfg["deployment"][key] for key in ("control_id", "execution_id")}
    if (not isinstance(operation_id, str) or re.fullmatch(r"[0-9a-f]{64}", operation_id) is None
            or identified.get("deployment") != deployment or not isinstance(identified.get("compatibility"), dict)):
        raise RuntimeError("execution host preparation identity differs")
    recipe = pool_contract(ROOT)
    compatibility = identified["compatibility"]
    if (set(compatibility) != set(recipe) | {"golden_dependency"}
            or any(compatibility.get(key) != value for key, value in recipe.items())):
        raise RuntimeError("execution host pool contract differs from control host")
    golden_dependency = compatibility["golden_dependency"]
    target = golden_dependency.get("target_environment") if isinstance(golden_dependency, dict) else None
    markers = target.get("markers") if isinstance(target, dict) else None
    if (not isinstance(golden_dependency, dict)
            or set(golden_dependency) != {"schema", "target_environment", "npm_version", "apt_package_manifest_sha256"}
             or re.fullmatch(r"[0-9a-f]{64}", str(golden_dependency.get("apt_package_manifest_sha256", ""))) is None
            or golden_dependency.get("schema") != 1
            or not isinstance(target, dict) or target.get("schema") != 2
            or target.get("source") != "verified-target-interpreter"
            or not isinstance(target.get("tags"), list) or not target["tags"]
            or not isinstance(markers, dict)
            or re.fullmatch(r"\d+\.\d+\.\d+", str(markers.get("python_full_version", ""))) is None
            or re.fullmatch(r"[0-9a-f]{64}", str(target.get("interpreter_sha256", ""))) is None
            or re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",
                            str(golden_dependency.get("npm_version", ""))) is None):
        raise RuntimeError("execution host golden dependency identity is invalid")
    if hashlib.sha256(json.dumps(compatibility, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False).encode()).hexdigest() != operation_id:
        raise RuntimeError("execution host preparation content identity differs")
    directory = ROOT / "state/distributed"
    for parent in (directory, *directory.parents):
        if parent.is_symlink(): raise ValueError("unsafe local preparation journal")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_json(directory / ("preparation-" + operation_id + ".json"), identified, 0o600)
    started = False
    source_fetched = False
    last_attempt = None
    observed = None
    try:
        while True:
            request = {'operation_id': operation_id}
            if observed is not None:
                request['after'] = observed
            status = broker_read_resilient(cfg, 'template_preparation_status', request, quiet=True)
            if status.get("operation_id") != operation_id or status.get("deployment") != deployment:
                raise RuntimeError("preparation status identity differs")
            phase = status.get("phase")
            attempt = status.get('attempt')
            if attempt != last_attempt:
                view.reset()
                last_attempt = attempt
            # Do not draw a new empty bar for a retained failed attempt before retrying.
            if phase not in {'not_started','failed','interrupted','canceled'}:
                view.update(phase, status.get('progress'))
            if phase == "ready":
                result = status.get("result")
                coverage=recipe.get("coverage") or {}
                if (not isinstance(result,dict) or result.get("kind") != "download-only-pool"
                        or result.get("complete") is not True
                        or any(result.get(key)!=coverage.get(key) for key in ("tasks","repos","conda_recipes"))
                        or result.get("runtime_integrated") is not True
                        or result.get("prepared_setups") is not True
                        or not isinstance(result.get("generation"), str)):
                    raise RuntimeError("broker reported no fully integrated offline SWE-Gym generation")
                atomic_json(directory / ("preparation-" + operation_id + ".json"), {**identified, "result": result}, 0o600)
                view.finish(True)
                return result
            if phase in {"not_started", "failed", "interrupted", "canceled"}:
                if started:
                    if phase == "not_started":
                        raise RuntimeError(
                            "preparation " + operation_id +
                            " start remains unconfirmed; rerun make superbench-fetch "
                            "ADAPTER=swe-gym-lite to rediscover it; "
                            "no mutation was blindly retried")
                    error = str(status.get('error'))
                    for pattern in (
                            r'RuntimeError: fetch download budget reached: ([0-9.]+/[0-9.]+ GiB) received in fetch namespace',
                            r'RuntimeError: planned archive download exceeds fetch budget: ([0-9.]+ GiB received \+ [0-9.]+ GiB remaining > [0-9.]+ GiB limit)'):
                        matched = re.fullmatch(pattern, error)
                        if matched:
                            print('\nfetch | LIMITE DE TÉLÉCHARGEMENT | ' + matched.group(1), flush=True)
                            break
                    raise RuntimeError(_fetch_failure_detail(status))
                error = status.get("error")
                # Only an explicit new make superbench-fetch invocation retries
                # a terminal failed job; the broker verifies process/cgroup
                # absence and preserves all old bytes before admitting it.
                retryable_preflight_failure = phase in {"failed", "interrupted", "canceled"}
                if phase != "not_started" and not retryable_preflight_failure:
                    raise RuntimeError("fetch zombie preserved (" + str(phase) + "): " +
                                       str(error) + "; administrative cleanup required")
                admission = broker(cfg, 'template_preparation_preflight',
                                   {'operation_id': operation_id}, timeout=_distributed_operation_timeout())
                if (admission.get('operation_id') != operation_id
                        or admission.get('deployment') != deployment):
                    raise RuntimeError('preparation preflight identity differs')
                _require_remote_storage(admission)
                if not source_fetched and fetch_source is not None:
                    fetch_source()
                    source_fetched = True
                started = True
                # Start exactly once. A lost response triggers read-only
                # reconciliation instead of a duplicate start request.
                try:
                    broker(cfg, "prepare_templates", {"operation_id": operation_id,
                        "compatibility": identified["compatibility"],
                        "retry": retryable_preflight_failure}, timeout=60)
                except (TransportFailure, RemoteFailure) as exc:
                    if isinstance(exc, IdentityFailure):
                        raise
                    if isinstance(exc, RemoteFailure) and getattr(exc, "status", None) not in {
                            502, 503, 504, 520, 521, 522, 523, 524}:
                        raise
            elif phase not in {"starting", "running", "validating"}:
                raise RuntimeError("unknown preparation phase: " + str(phase))
            # The broker accepts long-poll observations only for active jobs.
            # A just-started (or explicitly retried) job must be rediscovered
            # with a plain read; never replay its prior terminal observation.
            observed = ({'phase': phase, 'attempt': attempt,
                         'progress': status.get('progress')}
                        if phase in {'starting', 'running', 'validating'} else None)
    except TransportFailure as exc:
        if isinstance(exc, RemoteFailure) and 400 <= exc.status < 500:
            raise RuntimeError("preparation " + operation_id + " rejected by broker: " + str(exc)) from exc
        raise RuntimeError("preparation " + operation_id + " has an unconfirmed remote outcome: " + str(exc) +
            "; rerun make superbench-fetch ADAPTER=swe-gym-lite to rediscover it; no mutation was blindly retried") from exc


def confirm_remote_shutdown(cfg, shutdown_id):
    sys.path.insert(0, str(ROOT / "apps/workstation-broker/src"))
    from workstation_broker.shutdown_observer import verify_stopped
    expected = {key: cfg["deployment"][key] for key in ("control_id", "execution_id")}
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        try:
            value = broker(cfg, "shutdown_status", {"shutdown_id": shutdown_id}, timeout=5)
        except IdentityFailure: raise
        except RemoteFailure as exc:
            if exc.status not in {502, 503, 504, 520, 521, 522, 523, 524}: raise
        except TransportFailure:
            pass  # A read may be repeated; connection failure is never stopped proof.
        else:
            if value.get("broker_stopped") is True:
                proof = verify_stopped(value, shutdown_id, "global", expected)
                acknowledged = broker(cfg, "shutdown_complete", {"shutdown_id": shutdown_id}, timeout=5)
                verify_stopped(acknowledged, shutdown_id, "global", expected)
                return proof
            if (value.get("shutdown_id") != shutdown_id or value.get("deployment") != expected
                    or value.get("project") != PROJECT or value.get("pending") is not True):
                raise RuntimeError("shutdown status has no verified matching handoff")
        time.sleep(0.2)
    raise RuntimeError("remote broker exit/cleanup confirmation unavailable; global shutdown incomplete")


def execution_environment(cfg):
    paths, local = cfg['paths'], cfg['local']
    os.environ.update({
        'WORKSTATION_CONFIG': str(ROOT / 'config/runner.toml'),
        'WORKSTATION_BROKER_SOCKET': str(paths['broker_runtime_directory'] / 'broker.sock'),
        'WORKSTATION_BROKER_STATE': str(paths['base_image'].parent / 'attempts'),
        'WORKSTATION_TEMPLATE_ROOT': str(paths['base_image'].parent / 'templates'),
        'WORKSTATION_BASE_IMAGE': str(paths['base_image']),
        'WORKSTATION_BROKER_LISTENER': 'unix',
        'WORKSTATION_BROKER_CONTROL_ID': cfg['deployment']['control_id'],
        'WORKSTATION_BROKER_EXECUTION_ID': cfg['deployment']['execution_id'],
        'WORKSTATION_BROKER_ADMIN_TOKEN': token_value(local['DIST_BROKER_ADMIN_TOKEN']),
        'WORKSTATION_BROKER_CONTROLLER_TOKEN': token_value(local['DIST_BROKER_CONTROLLER_TOKEN']),
    })


def execution_tunnel_environment(cfg, *, require_token):
    """Derive Compose interpolation from trusted role configuration, not caller env."""
    directory = cfg['paths']['broker_runtime_directory']
    if not isinstance(directory, Path) or not directory.is_absolute():
        raise ValueError('execution broker runtime directory must be a resolved absolute path')
    variables = {'DIST_BROKER_RUNTIME_DIR': str(directory)}
    if require_token:
        value = cfg['local'].get('DIST_BROKER_TUNNEL_TOKEN', '')
        if not isinstance(value, str) or not 30 <= len(value) <= 2048 or not re.fullmatch(r'[A-Za-z0-9._=-]+', value):
            raise ValueError('invalid/missing DIST_BROKER_TUNNEL_TOKEN')
        variables['DIST_BROKER_TUNNEL_TOKEN'] = value
    return variables


def execution_tunnel(cfg, action):
    if action not in {'up', 'down', 'ps'}: raise ValueError('invalid execution tunnel action')
    os.environ.update(execution_tunnel_environment(cfg, require_token=action == 'up'))
    # Separate project: control-host Docker teardown never touches this tunnel.
    options = ['up', '-d', '--wait', '--wait-timeout', '120'] if action == 'up' else [action]
    return run(['docker', 'compose', '-f', str(ROOT / 'compose.execution-tunnel.yaml'), *options])


def _run_execution_helper(module, *arguments, python=None, requires_proof=False):
    limit = _distributed_operation_timeout()
    policy = tomllib.loads((ROOT / "config/preparation.toml").read_text())["acquisition"]
    cadence = policy["progress_interval_seconds"]
    cleanup = policy["broker_read_timeout_seconds"]
    if (type(cadence) is not int or type(cleanup) is not int
            or not 1 <= cadence <= cleanup <= limit):
        raise RuntimeError("invalid execution helper supervision policy")
    interpreter = ROOT / ".venv-workstation-broker/bin/python" if python is None else python
    command = [interpreter, "-B", "-m", module, *arguments]
    watch = OperationWatch(limit + cleanup if requires_proof else limit,
                           prefix=HOST_PREFIX, description=module,
                           requires_proof=requires_proof)
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        read_fd, write_fd = os.pipe()
        try:
            try:
                process = subprocess.Popen(command, cwd=ROOT, stdout=stdout, stderr=stderr,
                    stdin=subprocess.DEVNULL, env={**os.environ, HOST_PHASE_FD: str(write_fd)},
                    pass_fds=(write_fd,), start_new_session=True)
            finally:
                os.close(write_fd)
            try:
                while True:
                    readable, _, _ = select.select([read_fd], [], [], min(cadence, watch.check()))
                    if not readable:
                        if process.poll() is not None:
                            raise RuntimeError(module + " left its operation stream open")
                        continue
                    data = os.read(read_fd, 65536)
                    if not data:
                        break
                    watch.feed(data)
                status = process.wait(timeout=watch.check())
                if status:
                    stderr.seek(0, os.SEEK_END)
                    stderr.seek(max(0, stderr.tell() - 8000))
                    raise subprocess.CalledProcessError(status, command, stderr=stderr.read().decode(errors="replace"))
                watch.require_complete()
            finally:
                _reap_command(process, cleanup)
        finally:
            os.close(read_fd)
        stdout.seek(0)
        proof = stdout.read(MAX_BODY + 1)
        if len(proof) > MAX_BODY:
            raise RuntimeError(module + " exceeded the execution proof size")
        return proof.decode().strip()


def local_down(cfg):
    print("scope=execution-local; global=false; control host campaign/services are not stopped by this command. Run make down on control host for global shutdown.", flush=True)
    execution_environment(cfg)
    sys.path.insert(0, str(ROOT / "apps/workstation-broker/src"))
    from gpt_trace_transport.local_templates import safe
    from workstation_broker.preparation import same_process
    from workstation_broker.shutdown_observer import verify_stopped
    runtime = cfg["paths"]["broker_runtime_directory"]
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    safe(runtime, directory=True)
    if runtime.stat().st_mode & 0o077: raise RuntimeError("local broker runtime is not private")
    record_path = runtime / "broker-process.json"
    expected = {key: cfg["deployment"][key] for key in ("control_id", "execution_id")}
    record = json.loads(safe(record_path).read_bytes()) if record_path.exists() else None
    if record is not None and record.get("deployment") != expected:
        raise RuntimeError("local broker identity belongs to another deployment")
    if record is None or not same_process(record["broker_identity"]):
        # The durable record can be absent/stale during a native broker restart.
        # An ACTIVE service must use the authenticated Unix-socket shutdown path,
        # never the offline helper. That helper checks inactive systemd itself.
        status = run(["systemctl", "show", "--property=ActiveState", "--value",
                      "gpt-trace-distributed-broker.service"], capture=True, timeout=30)
        pid = run(["systemctl", "show", "--property=MainPID", "--value",
                   "gpt-trace-distributed-broker.service"], capture=True, timeout=30)
        if status not in {"inactive", "failed"} or pid != "0":
            # Admin token and deployment identity bind this socket to this execution host.
            # A stale recorded PID is not a reason to touch unrelated processes.
            current = broker(cfg, "deployment_probe", local=True, timeout=15)
            if (current.get("status") != "ok" or current.get("project") != PROJECT
                    or current.get("execution_id") != expected["execution_id"]):
                raise RuntimeError("active execution broker did not prove its deployment identity")
        else:
            try:
                raw = _run_execution_helper("workstation_broker.local_shutdown")
            except subprocess.CalledProcessError as exc:
                details = (exc.stderr or "").strip()
                raise RuntimeError("execution-local offline cleanup failed: " +
                                   (details[-8000:] if details else str(exc))) from exc
            result = json.loads(raw)
            if (result.get("scope") != "execution-local" or result.get("global") is not False
                    or result.get("deployment") != expected or result.get("broker_stopped") is not True
                    or result.get("inventory", {}).get("absent") is not True):
                raise RuntimeError("local offline cleanup lacks verified absence")
            print("execution host local shutdown complete; control host global shutdown remains separate; permanent data/images retained.")
            return result
    barrier = broker_operation(cfg, "begin_shutdown", local=True)
    if barrier.get("draining") is not True or barrier.get("project") != PROJECT:
        raise RuntimeError("local mutation barrier unconfirmed")
    broker_operation(cfg, "destroy_all", local=True)
    proof = broker_operation(cfg, "inventory", local=True)
    if proof.get("absent") is not True or proof.get("project") != PROJECT:
        raise RuntimeError("local temporary resources remain")
    shutdown_id = secrets.token_hex(32)
    acknowledgement = broker(cfg, "shutdown", {"shutdown_id": shutdown_id, "scope": "execution-local"}, local=True, timeout=30)
    if acknowledgement.get("shutdown_id") != shutdown_id or acknowledgement.get("shutdown") is not True:
        raise RuntimeError("local broker shutdown handoff unconfirmed")
    path = runtime / ("shutdown-" + shutdown_id + ".json")
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        value = json.loads(safe(path).read_bytes())
        if value.get("status") == "failed": raise RuntimeError("local shutdown confirmation failed: " + str(value.get("error")))
        if value.get("status") == "stopped":
            verify_stopped(value, shutdown_id, "execution-local", expected)
            if same_process(value["broker_identity"]): raise RuntimeError("native broker still exists")
            print("execution host local shutdown confirmed; control host campaign/services remain outside this local scope; permanent data/images retained.")
            return value
        time.sleep(0.2)
    raise RuntimeError("local broker exit confirmation timed out")


def install_unit(cfg):
    if not re.fullmatch(r"[a-zA-Z0-9_./-]+", str(ROOT)):
        raise ValueError("systemd unit requires an unambiguous repository path")
    source = ROOT / "infra/workstation/systemd/gpt-trace-distributed-broker.service.in"
    output = Path("/etc/systemd/system/gpt-trace-distributed-broker.service")
    content = source.read_text().replace("@REPOSITORY@", str(ROOT)).encode()
    for path in (output, *output.parents):
        if path.is_symlink(): raise ValueError("unsafe systemd unit destination")
    if output.exists():
        if output.read_bytes() == content: return
        # Do not replace an unrelated service or a previous checkout identity.
        if (b"WorkingDirectory=" + str(ROOT).encode() + b"\n") not in output.read_bytes():
            raise RuntimeError("existing distributed service belongs to another checkout")
    fd, name = tempfile.mkstemp(prefix=".gpt-trace-broker-", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, output)
        run(["systemctl", "daemon-reload"])
    finally:
        Path(name).unlink(missing_ok=True)


def global_down(cfg):
    """control host coordinates cleanup; local producers stop even on credential failure."""
    if cfg["deployment"]["role"] != "control":
        raise RuntimeError("global shutdown must run on control host: make down; no local-only cleanup was performed")
    host("control", cfg)
    project_filter = "label=com.docker.compose.project=" + PROJECT
    before_volumes = set(run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines())
    running = run(["docker", "ps", "-q", "--filter", project_filter,
                   "--filter", "label=com.docker.compose.service=runner"], capture=True).splitlines()
    if running: run(["docker", "stop", "--time", "30", *running])
    try:
        full = config("control")
        environment(full)
        draining = broker_operation(full, "begin_shutdown")
        if draining.get("draining") is not True or draining.get("project") != PROJECT:
            raise RuntimeError("execution host did not acknowledge the shutdown mutation barrier")
        before = broker_operation(full, "inventory")
        if before.get("project") != PROJECT: raise RuntimeError("remote project identity differs")
        broker_operation(full, "destroy_all")
        proof = broker_operation(full, "inventory")
        if proof.get("absent") is not True or proof.get("project") != PROJECT:
            raise RuntimeError("execution host cleanup has no authenticated absence proof")
        shutdown_id = secrets.token_hex(32)
        reply = broker(full, "shutdown", {"shutdown_id": shutdown_id, "scope": "global"}, timeout=30)
        if (reply.get("shutdown_id") != shutdown_id or reply.get("absent") is not True
                or reply.get("shutdown") is not True):
            raise RuntimeError("execution host broker did not acknowledge the clean shutdown handoff")
        stopped = confirm_remote_shutdown(full, shutdown_id)
        directory = ROOT / "state/distributed"
        for parent in (directory, *directory.parents):
            if parent.is_symlink(): raise ValueError("unsafe cleanup journal")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        from gpt_trace_transport.local_templates import atomic_json
        atomic_json(directory / "last-cleanup.json", {"control_id": cfg["deployment"]["control_id"],
            "execution_id": cfg["deployment"]["execution_id"], "observed_at": time.time(),
            "inventory": proof, "broker_exit_confirmation": stopped}, 0o600)
    finally:
        # Label-scoped Docker teardown does not depend on Compose interpolation,
        # valid remote certificates, a running database, or a secret generator.
        ids = run(["docker", "ps", "-aq", "--filter", project_filter], capture=True).splitlines()
        if ids:
            run(["docker", "stop", "--time", "30", *ids])
            run(["docker", "rm", *ids])  # Deliberately no -v/--volumes.
        networks = run(["docker", "network", "ls", "-q", "--filter", project_filter], capture=True).splitlines()
        if networks: run(["docker", "network", "rm", *networks])
        if run(["docker", "ps", "-aq", "--filter", project_filter], capture=True):
            raise RuntimeError("control host project containers remain after shutdown")
        after_volumes = set(run(["docker", "volume", "ls", "--format", "{{.Name}}"], capture=True).splitlines())
        if before_volumes - after_volumes:
            raise RuntimeError("pre-existing Docker volumes disappeared during shutdown")
    print("Global shutdown confirmed; execution host native broker stopped; temporary execution host resources absent; control host services stopped; data and permanent images retained.")


def control_up(cfg, *, minimal=False):
    verify_storage(cfg)
    run([sys.executable, "scripts/project_state.py", "core"])
    broker(cfg, "probe")
    services = ("kali-workstation-controller", "workstation-gateway") if minimal else CORE
    _start_compose_services(services)


def control(cfg, action, args):
    if action == "down": return global_down(cfg)
    host("control", cfg, build_tools=action in {"build", "requirements"})
    if action == "reconcile" and getattr(args, "compose_job", None):
        name = args.compose_job
        match = re.fullmatch(re.escape(PROJECT) + r"-([a-z0-9][a-z0-9_-]*)-[0-9a-f]{32}", name)
        if match is None:
            raise ValueError("invalid Compose job reconciliation name")
        budget, probe, interval = _compose_controls()
        identity, status = _reconcile_compose_job(
            name, match[1], args.container_id, budget=budget, probe=probe, interval=interval)
        print(json.dumps({"name": name, "container_id": identity, "state": status}))
        return
    if action == "init-storage": return init_storage(cfg)
    if action == "restore": return restore(cfg, args.directory)
    if action in {"requirements", "build"}:
        from host_requirements import verify_host_requirements
        if not verify_host_requirements(role="control", verbose=action == "build"):
            raise RuntimeError("control host prerequisites failed")
        import project_state
        project_state.validate_core_inputs(project_state.parse_env(project_state.ENV_PATH))
    environment(cfg)
    if action == "requirements":
        compose("config", "--quiet")
        print("requirements: ok (control; host packages, Docker Engine/Compose/Buildx, GPU devices, Compose configuration)")
        return
    if action == "build":
        # Only empty/new persistent directories may be initialized. Existing
        # data outside the declared storage root is never migrated implicitly.
        init_storage(cfg)
        import build
        build.ensure_builder(ROOT)
        _build_compose_services(build.BUILDER_NAME, ("storage", "teacher-browser",
                                "kali-workstation-controller", "workstation-gateway", "runner", "benchmark-fetch"))
        build.verify_manifests(ROOT)
        return
    if action in {"up", "kali_control"}:
        return control_up(cfg, minimal=action == "kali_control")
    if action == "throw_volumes":
        # The historical explicit THROW confirmation and source/cache retention
        # remain in this script. Its shutdown is the same global coordinator.
        return run([sys.executable, "scripts/throw_volumes.py"])
    verify_storage(cfg)
    if action == "reconcile":
        print(json.dumps(broker(cfg, "inventory"), indent=2))
        return
    if action in {"doctor", "acceptance"}:
        control_up(cfg)
        broker(cfg, "probe")
        if action == "acceptance":
            values = ["--adapter", args.adapter] if args.adapter else []
            return _run_compose_job("runner", "/app/tools/distributed_acceptance.py", *values, entrypoint="python")
        doctor_tests("control")
        node = Path("/dev/dri/renderD128")
        driver = Path("/sys/class/drm/renderD128/device/driver")
        # Intel i915/xe, AMD and Nouveau render nodes are acceptable; the real
        # Chromium renderer is verified by teacher_gpu_doctor.py below.
        if not node.is_char_device() or not driver.exists():
            raise RuntimeError("control host needs a working GPU DRM render node")
        compose("exec", "-T", "teacher-browser", "/usr/local/bin/browser-healthcheck")
        _run_compose_job("runner", "/app/tools/teacher_gpu_doctor.py", entrypoint="python")
        return _run_compose_job("runner", "doctor")
    if action == "tunnels":
        control_up(cfg)
        return run([sys.executable, "scripts/tunnels.py"])
    if action in {"auth", "run", "resume", "start_kali", "register_apps"}:
        control_up(cfg)
        run([sys.executable, "scripts/tunnels.py"])
    if action in {"status_kali", "stop_kali"}:
        control_up(cfg, minimal=True)
    if action == "superbench-fetch":
        if not args.adapter: raise ValueError("ADAPTER is required")
        run([sys.executable, "scripts/project_state.py", "core"])
        if args.adapter == "swe-gym-lite":
            return preparation_fetch(cfg, fetch_source=lambda: _run_compose_job(
                "benchmark-fetch", "--adapter", args.adapter))
        _run_compose_job("benchmark-fetch", "--adapter", args.adapter)
        return
    mapping = {"auth": "superbench-auth", "run": "superbench-run", "pause": "superbench-pause",
        "resume": "superbench-resume-active", "status": "superbench-active-status",
        "start_kali": "manual-kali-start", "stop_kali": "manual-kali-stop",
        "status_kali": "manual-kali-status", "register_apps": "register-apps",
        "reset-recovery": "superbench-reset-recovery", "export-parquet": "export-parquet"}
    if action not in mapping: raise ValueError("operation does not belong to control host")
    arguments = []
    if action == "run":
        if args.adapter: arguments += ["--adapter", args.adapter]
        if args.limit is not None: arguments += ["--limit", str(args.limit)]
    if action == "reset-recovery":
        if not args.task: raise ValueError("TASK is required")
        arguments = [args.task, "--yes"]
    run([sys.executable, "scripts/project_state.py", "core"])
    if action == "export-parquet":
        (ROOT / "exports").mkdir(exist_ok=True)
        # Export needs PostgreSQL/storage, never a Kali or teacher browser.
        _start_compose_services(("postgres", "storage"))
        arguments = ["/data/exports/corpus.parquet"]
    if action in {"run", "resume"}:
        os.environ["GPT_TRACE_RUNNER_BUILD_ID"] = run(["git", "rev-parse", "HEAD"], capture=True)
    _run_compose_job("runner", mapping[action], *arguments, environment=("GPT_TRACE_RUNNER_BUILD_ID",))



def _broker_source_identity():
    paths = [ROOT / 'scripts/distributed.py', ROOT / 'config/runner.toml',
             ROOT / 'config/distributed.toml', ROOT / 'infra/workstation/systemd/gpt-trace-distributed-broker.service.in']
    for directory in (ROOT / 'apps/workstation-broker/src', ROOT / 'shared/gpt_trace_transport'):
        paths.extend(directory.rglob('*.py'))
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0')
        digest.update(bytes.fromhex(file_sha(path)))
    return digest.hexdigest()


def _start_current_broker(cfg):
    from gpt_trace_transport.local_templates import safe
    service = 'gpt-trace-distributed-broker.service'
    run(['systemctl', 'enable', '--now', service])
    _wait_local_broker(cfg)
    expected = _broker_source_identity()
    record_path = cfg['paths']['broker_runtime_directory'] / 'broker-process.json'

    def matches():
        record = json.loads(safe(record_path).read_bytes())
        pid = run(['systemctl', 'show', '--property=MainPID', '--value', service], capture=True)
        return (record['broker_identity']['pid'] == int(pid)
                and record.get('deployment') == {key: cfg['deployment'][key] for key in ('control_id', 'execution_id')}
                and record.get('source_sha256') == expected)

    if not matches():
        run(['systemctl', 'restart', service])
        _wait_local_broker(cfg)
        if not matches():
            raise RuntimeError('broker did not load the current source identity')


def _configure_idle_fetch_builder(cfg):
    import fcntl
    # The preparation worker holds this slot for its entire lifetime. Do not
    # restart its builder on a concurrent make up if the DNS has changed.
    directory = cfg['paths']['base_image'].parent / 'preparations'
    directory.mkdir(mode=0o700, exist_ok=True)
    from gpt_trace_transport.local_templates import safe
    safe(directory, directory=True)
    fd = os.open(directory / 'build-slot.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError('untrusted preparation slot')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            configure_fetch_builder_dns(allow_change=False)
        else:
            configure_fetch_builder_dns()
    finally:
        os.close(fd)


def _wait_local_broker(cfg):
    policy = tomllib.loads((ROOT / "config/preparation.toml").read_text())["acquisition"]
    budget = _distributed_operation_timeout()
    probe = policy["broker_read_timeout_seconds"]
    interval = policy["progress_interval_seconds"]
    if (type(probe) is not int or type(interval) is not int
            or not 1 <= interval <= probe <= budget):
        raise RuntimeError("invalid versioned broker startup policy")
    deadline = time.monotonic() + budget
    last_error = None
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            result = broker(cfg, "probe", local=True, timeout=min(probe, remaining))
            if result.get("project") != PROJECT or result.get("status") != "ok":
                raise RuntimeError("execution broker startup proof differs")
            return
        except (OSError, RuntimeError) as exc:
            last_error = exc
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(interval, remaining))
    raise TimeoutError("execution host broker startup deadline exceeded") from last_error


def execution(cfg, action, args):
    allowed = {"requirements", "build", "up", "doctor", "status", "kali_control", "serve", "down"}
    if action not in allowed:
        raise RuntimeError("this operation belongs to control host; execution host never runs control-plane services")
    host("execution", cfg, docker=action in {"requirements", "build"}, build_tools=action in {"requirements", "build"})
    paths = cfg["paths"]
    if action == "down":
        result = local_down(cfg)
        run(['systemctl', 'disable', 'gpt-trace-distributed-broker.service'])
        execution_tunnel(cfg, 'down')
        return result
    if action == "requirements":
        # Use the same interpolation values as the real execution-tunnel launch.
        # Compose does not read broker_runtime_directory from distributed.toml.
        os.environ.update(execution_tunnel_environment(cfg, require_token=True))
        from host_requirements import verify_host_requirements
        if not verify_host_requirements(require_root=True, role="execution", golden_build=True,
                                        acquire=True, verbose=False):
            raise RuntimeError("execution host prerequisites failed")
        import build
        image = build._workstation_image_builder(ROOT)
        image.preflight()
        image._safe_parent()
        image.require_host_build_runtime()
        run(["docker", "compose", "-f", str(ROOT / "compose.execution-tunnel.yaml"),
             "config", "--quiet"])
        print("requirements: ok (execution; host packages, KVM/libvirt, locked offline Rust crates, Kali golden preflight, tunnel Compose)")
        return
    if action == "build":
        from host_requirements import verify_host_requirements
        if not verify_host_requirements(require_root=True, role="execution", golden_build=True):
            raise RuntimeError("execution host prerequisites failed; run sudo make requirements")
        domains = run(["virsh", "-c", "qemu:///system", "list", "--all", "--name"], capture=True).splitlines()
        if any(x.startswith("gpt-trace-ws-") for x in domains):
            raise RuntimeError("preserve existing attempts before installing broker/images")
        import build
        build.build_verified_resolver(ROOT)
        build.build_host_broker(ROOT)
        build.build_workstation_base_image(ROOT)
        build.verify_workstation_image(ROOT)
        install_unit(cfg)
        return
    if action == "serve":
        runtime = paths["broker_runtime_directory"]
        runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
        runtime.chmod(0o700)
        limits = tomllib.loads((ROOT / "config/runner.toml").read_text())["workstation"]
        if limits["provider"] != "libvirt": raise ValueError("libvirt provider required")
        execution_environment(cfg)
        os.environ["GPT_TRACE_BROKER_SOURCE_SHA256"] = _broker_source_identity()
        python = ROOT / ".venv-workstation-broker/bin/python"
        os.execv(str(python), [str(python), "-m", "workstation_broker.server"])
    if action in {"up", "kali_control", "doctor"}:
        install_unit(cfg)
        execution_environment(cfg)
        if (paths["base_image"].parent / "broker-drain.json").exists():
            try:
                _run_execution_helper("workstation_broker.admission")
            except subprocess.CalledProcessError as exc:
                raise RuntimeError("execution admission failed: " + (exc.stderr or str(exc)).strip()) from exc
        _configure_idle_fetch_builder(cfg)
        _start_current_broker(cfg)
        execution_tunnel(cfg, 'up')
        if action != "doctor": return
    if action in {"status", "doctor"}:
        execution_tunnel(cfg, 'ps')
        print(json.dumps(broker(cfg, "inventory", local=True), indent=2))
        if action == "doctor":
            doctor_tests("execution")
            try:
                print(_run_execution_helper("infra.workstation.image.build", "--verify",
                                            python=sys.executable, requires_proof=True), flush=True)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError("golden verification failed: " + (exc.stderr or str(exc))) from exc
            limits = tomllib.loads((ROOT / "config/runner.toml").read_text())["workstation"]
            if shutil.disk_usage(paths["base_image"].parent).free < limits["overlay_quota_gb"] * 1024 ** 3:
                raise RuntimeError("execution disk cannot reserve one complete configured overlay")


HISTORICAL = ("requirements", "build", "up", "doctor", "tunnels",
    "register_apps", "start_kali", "status_kali", "stop_kali", "auth", "run", "pause", "resume",
    "status", "reset-recovery", "superbench-fetch", "export-parquet", "down", "throw_volumes", "kali_control")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=(*HISTORICAL, "serve", "backup", "restore", "init-storage", "reconcile", "acceptance"))
    parser.add_argument("--adapter")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--task")
    parser.add_argument("--directory")
    parser.add_argument("--compose-job")
    parser.add_argument("--container-id")
    args = parser.parse_args(argv)
    if args.compose_job is not None and args.action != "reconcile":
        parser.error("--compose-job requires reconcile")
    if args.container_id is not None and (
            not args.compose_job or re.fullmatch(r"[0-9a-f]{64}", args.container_id) is None):
        parser.error("--container-id requires --compose-job and a full Docker container ID")
    if args.limit is not None and args.limit < 1: parser.error("LIMIT must be positive")
    if args.action == "superbench-fetch" and not args.adapter: parser.error("ADAPTER is required")
    if args.action == "reset-recovery" and not args.task: parser.error("TASK is required")
    if args.action in {"backup", "restore"} and not args.directory: parser.error("--directory is required")
    cfg = config(credentials=(args.compose_job is None
                              and args.action not in {"backup", "restore", "init-storage", "down"}))
    role = cfg["deployment"]["role"]
    if args.compose_job is not None and role != "control":
        raise RuntimeError("Compose job reconciliation belongs to the control host")
    if args.action == "backup":
        if role != "control": raise RuntimeError("cold backup belongs to control host")
        host("control", cfg)
        return backup(args.directory)
    return (control if role == "control" else execution)(cfg, args.action, args)


if __name__ == "__main__":
    try: main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError) as exc:
        if len(sys.argv) > 1 and sys.argv[1] == 'superbench-fetch':
            _record_fetch_failure(exc)
            _FetchBar().finish(False)
            print('fetch | '+str(exc),file=sys.stderr,flush=True)
        else:
            print("distributed operation failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1)

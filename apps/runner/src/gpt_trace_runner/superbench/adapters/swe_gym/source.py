"""Pinned public Lite source. Campaign reads are entirely offline."""
from __future__ import annotations

import hashlib
import json
import os
import re
import types
import urllib.request
from collections import Counter
from pathlib import Path

from gpt_trace_transport.local_templates import safe, sync_directory
from gpt_trace_transport.object_store import ObjectStore

from .harness import ROOT, PINS, load, _eval_setup_function

PARQUET = "train-00000-of-00001.parquet"


def stable(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            value.update(chunk)
    return value.hexdigest()


def contract():
    path = ROOT / "contract.json"
    if digest(path) != PINS["contract_sha256"]:
        raise RuntimeError("SWE-Gym Lite recipe contract changed")
    data = json.loads(path.read_text())
    if not data["tasks"] or not data["environments"]:
        raise RuntimeError("SWE-Gym Lite task/environment contract changed")
    return data


def repository_counts(data=None):
    data = contract() if data is None else data
    return dict(Counter(item["repo"] for item in data["tasks"].values()))


def harness(data=None):
    data = contract() if data is None else data
    def get(url):
        # The pinned upstream function still chooses paths at exact base_commit.
        # Every HTTP 404 used by its path search is also recorded explicitly.
        if url not in data["snapshots"]:
            raise RuntimeError(f"unmapped pinned source URL: {url}")
        return types.SimpleNamespace(**data["snapshots"][url])
    return load(get)


def validate_rows(rows):
    data = contract()
    expected = repository_counts(data)
    if len(rows) != len(data["tasks"]) or Counter(row["repo"] for row in rows) != expected:
        raise RuntimeError("SWE-Gym Lite task distribution differs from the pinned contract")
    if len({row["instance_id"] for row in rows}) != len(data["tasks"]):
        raise RuntimeError("duplicate Lite instance IDs")
    official = harness(data)
    evaluate_setup = _eval_setup_function()
    seen = set()
    for row in rows:
        item = data["tasks"].get(row["instance_id"])
        if item is None or any(row[key] != item[key] for key in ("repo", "base_commit", "version")):
            raise RuntimeError("unmapped task or Lite source contract drift")
        if "environment_setup_commit" in row and row["environment_setup_commit"] != row["base_commit"]:
            raise RuntimeError("Lite environment source must be the exact task base commit")
        specs = official.constants.MAP_REPO_VERSION_TO_SPECS[row["repo"].lower()][row["version"]]
        repo_script = official.test_spec.make_repo_script_list(
            specs, row["repo"].lower(), "/testbed", row["base_commit"], "testbed")
        if repo_script != item["repo_script_list"]:
            raise RuntimeError("official SWE-Gym repository setup drift")
        evaluation = official.test_spec.make_eval_script_list(
            row, specs, "testbed", "/testbed", row["base_commit"], row["test_patch"])
        if evaluate_setup(specs, "testbed", "/testbed", row["base_commit"]) != evaluation[:-4]:
            raise RuntimeError("official evaluation preparation prefix differs")
        original = official.test_spec.make_env_script_list(row, specs, "testbed")
        env_hash = hashlib.sha256(str(original).encode("utf-8")).hexdigest()[:22]
        if env_hash != item["env_hash"] or original != data["environments"][env_hash]["original_script"]:
            raise RuntimeError("official SWE-Gym environment hash drift")
        stored = official.test_spec.make_env_script_list(row, specs, data["environments"][env_hash]["stored_name"])
        if stored != data["environments"][env_hash]["stored_script"]:
            raise RuntimeError("stored environment transformation drift")
        for key in ("FAIL_TO_PASS", "PASS_TO_PASS"):
            values = json.loads(row[key]) if isinstance(row[key], str) else row[key]
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise RuntimeError("invalid evaluator-side oracle data")
        if not row["FAIL_TO_PASS"] or not row["test_patch"] or not row["problem_statement"].strip():
            raise RuntimeError("incomplete Lite task")
        seen.add(env_hash)
    if len(seen) != len(data["environments"]):
        raise RuntimeError("official Lite environment hash coverage changed")
    return data


def read_rows(root):
    import pyarrow.parquet as pq
    path = Path(root) / PARQUET
    if not path.is_file() or path.is_symlink() or digest(path) != PINS["parquet_sha256"]:
        raise RuntimeError("missing/mutated pinned Lite parquet; run make superbench-fetch ADAPTER=swe-gym-lite")
    rows = pq.read_table(path).to_pylist()
    validate_rows(rows)
    return rows


def fetch(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    target = root / PARQUET
    sha = PINS['parquet_sha256']
    store = ObjectStore(root.parent)
    with store.acquisition(sha):
        _fetch_parquet(store, target, sha)
    read_rows(root)


def _fetch_parquet(store, target, sha):
    partial = target.with_suffix('.part')
    if target.exists() or target.is_symlink():
        canonical = store.publish(target, sha, seal_owned=True)
        if partial.is_file() and not partial.is_symlink() and partial.samefile(canonical):
            partial.unlink()
            sync_directory(target.parent)
        return
    cached = store.find(sha)
    if cached is not None:
        os.link(cached, target)
        sync_directory(target.parent)
        return
    url = ("https://huggingface.co/datasets/SWE-Gym/SWE-Gym-Lite/resolve/"
           + PINS["dataset_revision"] + "/data/" + PARQUET)
    retained = partial.exists() or partial.is_symlink()
    if retained:
        safe(partial, owner=os.geteuid())
        if partial.stat().st_nlink != 1:
            raise RuntimeError('parquet partial has multiple references')
    if not retained or digest(partial) != sha:
        _receive_parquet(url, partial, retained)
    canonical = store.publish(partial, sha, seal_owned=True)
    os.link(canonical, target)
    partial.unlink()
    sync_directory(target.parent)


def _receive_parquet(url, partial, retained):
    offset = partial.stat().st_size if retained else 0
    headers = {'Accept-Encoding': 'identity'}
    if offset:
        headers['Range'] = f'bytes={offset}-'
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        if not response.geturl().startswith('https://'):
            raise RuntimeError('parquet source redirected outside HTTPS')
        if response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
            raise RuntimeError('parquet source changed its transfer encoding')
        if offset:
            range_header = response.headers.get('Content-Range', '')
            match = re.fullmatch(r'bytes ([0-9]+)-([0-9]+)/([0-9]+)', range_header)
            if response.status != 206 or match is None:
                raise RuntimeError('parquet source did not resume the retained range')
            start, end, size = map(int, match.groups())
            if (start != offset or end < start or end + 1 != size
                    or response.headers.get('Content-Length') != str(size - offset)):
                raise RuntimeError('parquet source range differs from the retained bytes')
        elif response.status != 200:
            raise RuntimeError('parquet source did not supply the complete response')
        mode = 'ab' if retained else 'xb'
        with partial.open(mode) as output:
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())


def source_fingerprint():
    return hashlib.sha256(stable(PINS)).hexdigest()


def export_inputs(destination, root):
    """Only safe recipes/source snapshots leave the evaluator-side source cache."""
    fetch(root)
    rows = read_rows(root)
    data = validate_rows(rows)
    official = harness(data)
    tasks = {key: dict(value) for key, value in data["tasks"].items()}
    for row in rows:
        specs = official.constants.MAP_REPO_VERSION_TO_SPECS[row["repo"].lower()][row["version"]]
        commands = official.test_spec.make_eval_script_list(row, specs, "testbed", "/testbed", row["base_commit"], row["test_patch"])
        # All install/setup commands are clean-base inputs. The four remaining
        # entries contain evaluator-only hidden data and never leave this cache.
        tasks[row["instance_id"]]["eval_setup_commands"] = commands[:-4]
    safe = {"pins": PINS, "source_fingerprint": source_fingerprint(),
            "tasks": tasks, "environments": data["environments"],
            "snapshots": data["snapshots"]}
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "inputs.json").write_bytes(stable(safe))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--export", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=Path(os.environ.get(
        "GPT_TRACE_SUPERBENCH_SOURCE_ROOT", "/data/state/superbench/sources")) / "swe-gym-lite")
    args = parser.parse_args()
    export_inputs(args.export, args.source_root)

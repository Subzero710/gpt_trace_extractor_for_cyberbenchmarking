"""Load the pinned upstream functions without its Docker/dataset CLI imports.

All six upstream files are stored byte-for-byte. Only absolute package imports
are redirected into a private namespace. The five utility functions below are
compiled from their original AST, retaining the official path-selection logic.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import sys
import types
import uuid
from functools import cache
from pathlib import Path

ROOT = Path(__file__).parent
PINS = json.loads((ROOT / "pins.json").read_text())


def load(get):
    package = "_gpt_trace_swegym_" + uuid.uuid4().hex
    namespace = types.ModuleType(package)
    namespace.__path__ = [str(ROOT / "upstream")]
    sys.modules[package] = namespace
    for name, digest in PINS["upstream_files"].items():
        raw = (ROOT / "upstream" / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError(f"pinned SWE-Gym harness module changed: {name}")
    def module(name):
        path = ROOT / "upstream" / (name + ".py")
        obj = types.ModuleType(package + "." + name)
        obj.__file__ = str(path)
        obj.__package__ = package
        sys.modules[obj.__name__] = obj
        raw = path.read_text().replace("swegym.harness.", package + ".")
        exec(compile(raw, str(path), "exec"), obj.__dict__)
        return obj
    constants = module("constants")
    utils = types.ModuleType(package + ".utils")
    sys.modules[utils.__name__] = utils
    utils.__dict__.update(vars(constants))
    utils.__dict__.update(os=os, re=re, cache=cache, requests=types.SimpleNamespace(get=get))
    tree = ast.parse((ROOT / "upstream/utils.py").read_text())
    names = {"get_environment_yml_by_commit", "get_environment_yml",
             "get_requirements_by_commit", "get_requirements", "get_test_directives"}
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in selected} != names:
        raise RuntimeError("pinned SWE-Gym utility contract changed")
    exec(compile(ast.Module(body=selected, type_ignores=[]), "pinned-swegym-utils", "exec"), utils.__dict__)
    module("dockerfiles")
    test_spec = module("test_spec")
    parsers = module("log_parsers")
    grading = module("grading")
    return types.SimpleNamespace(constants=constants, utils=utils, test_spec=test_spec,
                                 parsers=parsers, grading=grading)


def _eval_setup_function():
    """Compile the preparation-only prefix of the verified upstream function."""
    path = ROOT / 'upstream/test_spec.py'
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PINS['upstream_files']['test_spec.py']:
        raise RuntimeError('pinned evaluation script producer changed')
    source = next(node for node in ast.parse(raw).body
                  if isinstance(node, ast.FunctionDef) and node.name == 'make_eval_script_list')
    start = [index for index, node in enumerate(source.body)
             if isinstance(node, ast.Assign) and len(node.targets) == 1
             and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'eval_commands']
    if len(start) != 1:
        raise RuntimeError('official evaluation setup boundary is ambiguous')
    tail, returned = source.body[-2:]
    if (not isinstance(tail, ast.AugAssign) or not isinstance(tail.target, ast.Name)
            or tail.target.id != 'eval_commands' or not isinstance(tail.op, ast.Add)
            or not isinstance(tail.value, ast.List)
            or [getattr(node, 'id', None) for node in tail.value.elts] != [
                'reset_tests_command', 'apply_test_patch_command', 'test_command', 'reset_tests_command']
            or not isinstance(returned, ast.Return) or getattr(returned.value, 'id', None) != 'eval_commands'):
        raise RuntimeError('official evaluation test-only boundary changed')
    body = source.body[start[0]:-2]
    names = {node.id for statement in body for node in ast.walk(statement)
             if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    parameters = ['specs', 'env_name', 'repo_directory', 'base_commit']
    if names - {*parameters, 'eval_commands'}:
        raise RuntimeError('official preparation prefix depends on evaluator-only inputs')
    producer = ast.parse('def evaluate_setup(' + ','.join(parameters) + '):\n    pass')
    producer.body[0].body = [*body, returned]
    namespace = {}
    exec(compile(ast.fix_missing_locations(producer), str(path), 'exec'), namespace)
    return namespace['evaluate_setup']


def build_inputs():
    """Derive safe build inputs exclusively from the pinned local recipe contract."""
    raw = (ROOT / 'contract.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PINS['contract_sha256']:
        raise RuntimeError('pinned recipe contract changed')
    contract = json.loads(raw)
    def get(url):
        if url not in contract['snapshots']:
            raise RuntimeError('unmapped pinned source URL: ' + url)
        return types.SimpleNamespace(**contract['snapshots'][url])
    official = load(get)
    evaluate_setup = _eval_setup_function()
    tasks = {}
    for key, task in contract['tasks'].items():
        specs = official.constants.MAP_REPO_VERSION_TO_SPECS[task['repo'].lower()][task['version']]
        commands = evaluate_setup(specs, 'testbed', '/testbed', task['base_commit'])
        tasks[key] = {**task, 'eval_setup_commands': commands}
    fingerprint = hashlib.sha256(json.dumps(PINS, sort_keys=True, separators=(',', ':'),
                                            ensure_ascii=False).encode()).hexdigest()
    return {'pins': PINS, 'source_fingerprint': fingerprint, 'tasks': tasks,
            'environments': contract['environments'], 'snapshots': contract['snapshots']}

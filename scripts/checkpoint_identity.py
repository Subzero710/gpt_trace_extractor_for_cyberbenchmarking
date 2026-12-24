"""Source dependencies for target computation checkpoints.

The component entry points are the computation API. Dependencies inside the
monolithic worker are discovered transitively. External execution units remain
whole-file identities until they expose their own closed computation API.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path


WORKER = 'scripts/superbench_pool.py'
ADAPTER = 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/'

# These are execution interfaces, not lists of revisions or ignored changes.
_COMMON = (
    'scripts/conda_abi_lock.py',
    'scripts/native_guest_execution.py',
    'scripts/native_guest_broker.py',
    'scripts/apt_metadata.py',
    'scripts/native_requirements.py',
    'scripts/verified_resolver_bridge.py',
    'rust/verified-resolver/Cargo.toml',
    'rust/verified-resolver/Cargo.lock',
    'rust/verified-resolver/src/main.rs',
    'infra/workstation/image/apt_downloads.py',
    'infra/workstation/image/template_conda_trace.py',
    ADAPTER + 'guest_runtime.py',
    ADAPTER + 'os_packages.py',
    ADAPTER + 'target_environment.py',
    ADAPTER + 'contract.json',
    ADAPTER + 'pins.json',
    ADAPTER + 'upstream/constants.py',
    ADAPTER + 'upstream/dockerfiles.py',
    'config/preparation.toml',
)
_COMPONENTS = {
    'conda-abi': (('_explore_conda_abi', '_native_pool_runtime'), _COMMON),
    'native-loading': (('_probe_native_loading_population', '_native_loading_recipe_contexts',
                        '_native_cross_wheel_edges', '_native_pool_runtime'),
                       _COMMON),
}


class DependencyBoundaryError(ValueError):
    """The computation cannot be identified through the declared source API."""


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _tree(raw):
    return ast.parse(raw, type_comments=True)


def _references(node):
    """Overapproximate references, including literal indirect names."""
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)} | {
        item.attr for item in ast.walk(node) if isinstance(item, ast.Attribute)} | {
        item.value for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)}


def _literal_default(value):
    if value is None or isinstance(value, ast.Constant):
        return True
    if isinstance(value, ast.Tuple):
        return all(_literal_default(item) for item in value.elts)
    return False


def _inert_definition(node, postponed_annotations):
    # Definition-time decorators and nonliteral default expressions are code,
    # even when the function itself is not called by a particular component.
    return (isinstance(node, ast.FunctionDef) and postponed_annotations
            and not node.decorator_list
            and all(_literal_default(item) for item in (*node.args.defaults, *node.args.kw_defaults)))


def _main_guard(node):
    return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Name) and node.test.left.id == '__name__'
            and len(node.test.ops) == len(node.test.comparators) == 1
            and isinstance(node.test.ops[0], ast.Eq)
            and isinstance(node.test.comparators[0], ast.Constant)
            and node.test.comparators[0].value == '__main__')


def _reject_reflection(node):
    # Namespace enumeration or arbitrary evaluation makes a syntactic call
    # closure unsound. A new reflective producer must expose a closed API
    # before it can have a scoped identity.
    for item in ast.walk(node):
        if (isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)
                and item.id in {'globals', 'locals', 'eval', 'exec', 'vars'}):
            raise DependencyBoundaryError('unresolved checkpoint namespace dependency: ' + item.id)
        if (isinstance(item, ast.Attribute)
                and item.attr in {'__globals__', '__dict__', '__getattribute__', '__getattr__',
                                  'currentframe', '_getframe'}):
            raise DependencyBoundaryError('unresolved checkpoint reflective dependency: ' + item.attr)
        if (isinstance(item, ast.Subscript) and isinstance(item.ctx, ast.Load)
                and isinstance(item.value, ast.Attribute) and item.value.attr == 'modules'
                and isinstance(item.value.value, ast.Name) and item.value.value.id == 'sys'):
            raise DependencyBoundaryError('unresolved checkpoint module namespace lookup')


def _external_references(relative, tree):
    """The guest/ABI modules receive the worker module through its explicit API."""
    if relative in {'scripts/native_guest_execution.py', 'scripts/conda_abi_lock.py'}:
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        for item in ast.walk(tree):
            if not isinstance(item, ast.Name) or item.id != 'pool' or not isinstance(item.ctx, ast.Load):
                continue
            parent = parents[item]
            if isinstance(parent, ast.Attribute) and parent.value is item:
                continue
            # The only module-valued transfer is the ABI producer's declared
            # argument, whose accesses are checked by this same traversal.
            if (relative == 'scripts/native_guest_execution.py' and isinstance(parent, ast.Call)
                    and isinstance(parent.func, ast.Attribute) and parent.func.attr == 'explore_guest'
                    and isinstance(parent.func.value, ast.Name) and parent.func.value.id == 'abi'
                    and len(parent.args) == 4 and parent.args[2] is item):
                continue
            raise DependencyBoundaryError('unresolved external checkpoint worker reference: ' + relative)
    else:
        for item in ast.walk(tree):
            if (isinstance(item, (ast.Import, ast.ImportFrom))
                    and ('superbench_pool' in ast.unparse(item) or 'native_guest_pool' in ast.unparse(item))):
                raise DependencyBoundaryError('undeclared external checkpoint worker import: ' + relative)
            if (isinstance(item, ast.Constant) and isinstance(item.value, str)
                    and ('superbench_pool.py' in item.value or 'native_guest_pool' in item.value)):
                raise DependencyBoundaryError('undeclared external checkpoint worker load: ' + relative)
    # These modules do not import the worker by a wildcard. Attribute names
    # and literal names conservatively include their callback API.
    return {item.attr for item in ast.walk(tree) if isinstance(item, ast.Attribute)} | {
        item.value for item in ast.walk(tree)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)}


class _LegacyABIContext(ast.NodeTransformer):
    """Compare the unchanged producer across the cache-context schema change."""
    def visit_Call(self, node):
        self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id == '_conda_abi_checkpoint_context':
            node.func.id = '_conda_abi_context'
        return node


def component_graph(worker, external, roots, *, legacy_abi=False):
    tree = _tree(worker)
    functions = {}
    initialization = []
    postponed = any(isinstance(node, ast.ImportFrom) and node.module == '__future__'
                    and any(name.name == 'annotations' for name in node.names) for node in tree.body)
    if not postponed:
        raise DependencyBoundaryError('checkpoint dependency graph requires postponed annotations')
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in functions:
                raise DependencyBoundaryError('ambiguous worker definition: ' + node.name)
            functions[node.name] = node
            if not _inert_definition(node, postponed):
                initialization.append(node)
        elif _main_guard(node):
            # The CLI chooses authenticated inputs. It is not executed by the
            # computation API, but the dispatch statement itself is bound.
            initialization.append(node)
        else:
            initialization.append(node)
    if legacy_abi:
        producer = functions['_explore_conda_abi']
        _LegacyABIContext().visit(producer)
    pending = set(roots)
    for node in initialization:
        if not _main_guard(node):
            pending.update(_references(node) & functions.keys())
    for relative, raw in external.items():
        if relative.endswith('.py') and relative != 'scripts/verified_resolver_bridge.py':
            pending.update(_external_references(relative, _tree(raw)) & functions.keys())
    selected = {}
    while pending:
        name = min(pending)
        pending.remove(name)
        if name in selected:
            continue
        node = functions[name]
        _reject_reflection(node)
        selected[name] = _digest(ast.dump(node, include_attributes=False).encode())
        pending.update((_references(node) & functions.keys()) - selected.keys())
    for node in initialization:
        _reject_reflection(node)
    dispatch = {name: _digest(ast.dump(functions[name], include_attributes=False).encode())
                for name in ('main', '_pool_cli_entry') if name in functions}
    return {'initialization': _digest(_canonical([ast.dump(node, include_attributes=False)
                                                for node in initialization])),
            'dispatch': dispatch, 'definitions': selected}


def _read(root, relative):
    path = root / relative
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('unsafe checkpoint source: ' + str(relative))
    return path.read_bytes()


def _history(root):
    path = root / 'checkpoint-history.json'
    if not path.exists():
        # Non-broker invocations have no admitted historical sources.
        return []
    if path.is_symlink() or not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o222:
        raise ValueError('unsealed checkpoint source history')
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, list):
        raise ValueError('invalid checkpoint source history')
    return rows


def component_identity(root, kind, origins):
    """Return the scoped identity and admitted old source maps for migration.

    Old source bytes are never executed. Their exact SHA-256 must match the
    broker's historical operation contract, and the computation closure must
    match the current one. All external execution inputs must also match.
    """
    root = Path(root)
    roots, paths = _COMPONENTS[kind]
    external = {relative: _read(root, relative) for relative in paths}
    external_digests = {relative: _digest(raw) for relative, raw in external.items()}
    worker = _read(root, WORKER)
    graph = component_graph(worker, external, roots)
    identity = {'schema': 1, 'component': kind, 'graph': _digest(_canonical(graph)),
                'sources': external_digests,
                'identity_engine': _digest(Path(__file__).read_bytes())}
    legacy_graph = component_graph(worker, external, roots, legacy_abi=kind == 'conda-abi')
    comparisons = {}
    origins = {str(Path(path)): Path(path) for path in origins}
    admitted = []
    for record in _history(root):
        if record['stage'] not in origins:
            continue
        previous = record['sources']
        if any(previous.get(relative) != sha for relative, sha in external_digests.items()):
            continue
        historical = root / record['worker']
        old = _read(root, record['worker'])
        if historical.stat().st_uid != 0 or historical.stat().st_mode & 0o222:
            raise ValueError('unsealed historical checkpoint worker')
        if _digest(old) != previous.get(WORKER):
            raise ValueError('historical checkpoint worker differs from its admitted digest')
        sha = previous[WORKER]
        if sha not in comparisons:
            try:
                comparisons[sha] = component_graph(
                    old, external, roots, legacy_abi=kind == 'conda-abi') == legacy_graph
            except (DependencyBoundaryError, KeyError, SyntaxError):
                comparisons[sha] = False
        if comparisons[sha]:
            admitted.append((origins[record['stage']], previous, record['golden']))
    return identity, admitted

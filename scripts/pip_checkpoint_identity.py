"""Source-bound identities for static recipes, Pip graphs and source proofs.

The legacy projection is a schema migration, not an exemption from source
verification. It reverses only the known checkpoint address/lookup edits;
all producer and validation code outside those edits must still match.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path


_ROOTS = {
    'static-recipes': ('_explore_static_task', 'python_version', 'conda_yaml',
                       'conda_pip_split', 'conda_direct_specs', 'conda_expected_transaction_keys'),
    'pip-solutions': ('_explore_pip_selection', '_native_resolve_registry', '_validate_pip_plan_graph'),
    'source-compilations': ('_prove_pip_source_compilation', '_native_source_wheel'),
    'source-builds': ('_native_source_candidate_metadata', '_check_legacy_setup_syntax'),
}


def _dump(node):
    return ast.dump(node, include_attributes=False)


def _parse(text):
    return ast.parse(text).body


def _definition(tree, name):
    matches = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    if len(matches) != 1:
        raise ValueError('ambiguous computation producer: ' + name)
    return matches[0]


def _replace_statements(function, before, after):
    """Require exactly one matching statement sequence; never erase other code."""
    expected = [_dump(node) for node in _parse(before)]
    matches = []
    for node in ast.walk(function):
        for field in ('body', 'orelse', 'finalbody'):
            body = getattr(node, field, None)
            if not isinstance(body, list):
                continue
            for index in range(len(body) - len(expected) + 1):
                if [_dump(item) for item in body[index:index + len(expected)]] == expected:
                    matches.append((body, index))
    if len(matches) != 1:
        raise ValueError('checkpoint schema migration does not match ' + function.name)
    body, index = matches[0]
    body[index:index + len(expected)] = _parse(after)


def bridge_host_names(raw):
    """Prove the old bridge uses only named capabilities of its host mapping."""
    tree = ast.parse(raw)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    names = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Name) or node.id != 'host' or not isinstance(node.ctx, ast.Load):
            continue
        parent = parents[node]
        if isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.ctx, ast.Load):
            key = parent.slice
        elif isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == 'get':
            call = parents[parent]
            if not isinstance(call, ast.Call) or call.func is not parent or len(call.args) != 1 or call.keywords:
                raise ValueError('unresolved Rust bridge host capability')
            key = call.args[0]
        elif isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and parent.func.id in functions:
            callee = functions[parent.func.id]
            if not parent.args or parent.args[0] is not node or not callee.args.args or callee.args.args[0].arg != 'host':
                raise ValueError('unresolved Rust bridge host transfer')
            continue
        else:
            raise ValueError('unresolved Rust bridge host namespace use')
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str) or not key.value.isidentifier():
            raise ValueError('nonliteral Rust bridge host capability')
        names.add(key.value)
    return tuple(sorted(names))


def _bridge_projection(tree, bridge, *, historical):
    names = bridge_host_names(bridge)
    function = _definition(tree, '_resolve_registry_plan')
    assignment = _parse('host = {' + ', '.join(repr(name) + ': ' + name for name in names) + '}')[0]
    returned = function.body[-1]
    if not isinstance(returned, ast.Return) or not isinstance(returned.value, ast.Call):
        raise ValueError('unknown Rust bridge dispatch')
    call = returned.value
    if not isinstance(call.func, ast.Attribute) or call.func.attr != 'solve' or not call.args:
        raise ValueError('unknown Rust bridge dispatch')
    old_namespace = ast.parse('globals()', mode='eval').body
    if historical and _dump(call.args[0]) == _dump(old_namespace):
        call.args[0] = ast.Name(id='host', ctx=ast.Load())
        function.body.insert(-1, assignment)
    elif (len(function.body) < 2 or _dump(function.body[-2]) != _dump(assignment)
          or _dump(call.args[0]) != _dump(ast.Name(id='host', ctx=ast.Load()))):
        raise ValueError('Rust bridge host capabilities differ from their source API')


def _legacy_projection(tree):
    # The receipt formats before operation-independent keys are deliberately
    # reconstructed from their schema. A change to any other AST is retained.
    function = _definition(tree, '_explore_static_task')
    expected = _parse('''
inputs = [logical, task, [target.as_dict() for target in targets], _resolver_runtime_identity()]
identity, relative, row = _recipe_checkpoint(pool, inputs)
if row is not None:
    raw = _planned_json(row)
''')
    actual = function.body[2:5]
    if (len(actual) != 3 or [_dump(node) for node in actual[:2]] != [_dump(node) for node in expected[:2]]
            or not isinstance(actual[2], ast.If) or actual[2].orelse
            or _dump(actual[2].test) != _dump(expected[2].test)
            or _dump(actual[2].body[0]) != _dump(expected[2].body[0])):
        raise ValueError('static recipe checkpoint schema differs')
    loop = _parse('''
identity = hashlib.sha256(json.dumps(
    [pool.operation_id, logical, task, [target.as_dict() for target in targets], _resolver_runtime_identity()],
    sort_keys=True, separators=(',', ':')).encode()).hexdigest()
relative = Path('metadata/static-recipes') / (identity + '.json')
for origin in pool.checkpoint_sources:
    checkpoint = origin / relative
    if checkpoint.is_symlink() or not checkpoint.resolve().is_relative_to(origin.resolve()):
        raise RuntimeError('unsafe static recipe checkpoint')
    if not checkpoint.is_file():
        continue
    raw = checkpoint.read_bytes()
    row = json.loads(raw)
''')
    loop[-1].body.extend(actual[2].body[1:])
    function.body[2:5] = loop
    _replace_statements(function, '''
if not (pool.stage / relative).is_file():
    write_new(pool.stage / relative, raw)
''', 'write_new(pool.stage / relative, raw)')
    _replace_statements(_definition(tree, '_explore_pip_selection'), '''
inputs = [key, group['target'], group['requirements'], group['constraints'], group['no_deps'], preferences]
identity, relative, saved = _solution_checkpoint(pool, inputs)
native_inputs = getattr(pool, 'native_inputs', None)
''', '''
identity = hashlib.sha256(json.dumps(
    [getattr(pool, 'operation_id', None), key, group['target'], group['requirements'],
     group['constraints'], group['no_deps'], preferences],
    sort_keys=True, separators=(',', ':')).encode()).hexdigest()
relative = Path('metadata/pip-solutions') / (identity + '.json')
native_inputs = getattr(pool, 'native_inputs', None)
saved = _native_checkpoint(pool, relative)
''')
    function = _definition(tree, '_prove_pip_source_compilation')
    _replace_statements(function, 'identity, checkpoint, previous = _compilation_checkpoint(pool, identity)', '''
key = hashlib.sha256(_planned_json(identity)).hexdigest()
checkpoint = Path('metadata/source-compilations') / (key + '.json')
previous = _native_checkpoint(pool, checkpoint)
''')
    _replace_statements(function, 'previous = _compilation_native_checkpoint(pool, identity, native_path)',
                        'previous = _native_checkpoint(pool, native_path)')
    _replace_statements(_definition(tree, '_native_source_candidate_metadata'),
                        'evidence, checkpoint, previous = _source_metadata_checkpoint(pool, evidence)', '''
identity = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
checkpoint = Path('metadata/source-builds') / (identity + '.json')
previous = _native_checkpoint(pool, checkpoint)
''')


def _roots(tree, kind, base):
    roots = set(_ROOTS[kind])
    if kind == 'static-recipes':
        main = _definition(tree, 'main')
        # The analyzer is a closure. Its exact source is already bound by the
        # dispatch identity; discover the global helpers it actually calls.
        for name in ('static_task_inputs', 'analyze_static_task'):
            nested = [node for node in main.body if isinstance(node, ast.FunctionDef) and node.name == name]
            if len(nested) != 1:
                raise ValueError('ambiguous static recipe analysis closure')
            roots.update(base._references(nested[0]))
        definitions = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        roots.intersection_update(definitions)
    return tuple(sorted(roots))


def _graph(worker, external, kind, base, *, historical=False, legacy=False):
    tree = ast.parse(worker, type_comments=True)
    _bridge_projection(tree, external['scripts/verified_resolver_bridge.py'], historical=historical)
    if legacy:
        _legacy_projection(tree)
    roots = _roots(tree, kind, base)
    return base.component_graph(ast.unparse(tree).encode(), external, roots)


def _source_contract(root, base):
    relative = 'shared/gpt_trace_transport/local_templates.py'
    raw = base._read(root, relative)
    tree = ast.parse(raw)
    nodes = [node for node in tree.body if isinstance(node, ast.Assign)
             and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
             and node.targets[0].id == 'FETCH_SOURCE_FILES']
    if len(nodes) != 1 or not isinstance(nodes[0].value, ast.Tuple):
        raise ValueError('ambiguous sealed fetch source contract')
    paths = ast.literal_eval(nodes[0].value)
    if (not all(isinstance(path, str) and Path(path).as_posix() == path
                and not Path(path).is_absolute() and '..' not in Path(path).parts for path in paths)
            or len(paths) != len(set(paths)) or relative not in paths):
        raise ValueError('invalid sealed fetch source contract')
    return paths, raw, nodes[0].value


def _legacy_external_digests(root, base, contract_raw, contract_node):
    """Only the source-list and read-only result-view schema edits commute.

    Derive their previous byte identities from the actual current sources.
    Any other change to a transport module remains an invalidation boundary.
    """
    relative = 'shared/gpt_trace_transport/local_templates.py'
    lines = contract_raw.splitlines(keepends=True)
    positions = {}
    for node in contract_node.elts:
        if isinstance(node, ast.Constant) and node.value in {
                'scripts/checkpoint_identity.py', 'scripts/pip_checkpoint_identity.py'}:
            if node.lineno != node.end_lineno or lines[node.lineno - 1].strip() != ('"' + node.value + '",').encode():
                raise ValueError('unknown checkpoint source-list schema')
            positions[node.value] = node.lineno - 1
    if set(positions) != {'scripts/checkpoint_identity.py', 'scripts/pip_checkpoint_identity.py'}:
        raise ValueError('incomplete checkpoint source-list schema')
    previous = set()
    removed = {positions['scripts/pip_checkpoint_identity.py']}
    previous.add(base._digest(b''.join(line for i, line in enumerate(lines) if i not in removed)))
    removed.update(positions.values())
    previous.add(base._digest(b''.join(line for i, line in enumerate(lines) if i not in removed)))
    result_path = 'shared/gpt_trace_transport/result_store.py'
    raw = base._read(root, result_path)
    tree = ast.parse(raw)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'ResultStore']
    if len(classes) != 1 or classes[0] is not tree.body[-1]:
        raise ValueError('unknown result store schema')
    method = classes[0].body[-1]
    lines = raw.splitlines(keepends=True)
    if (not isinstance(method, ast.FunctionDef) or method.name != 'entries'
            or method.end_lineno != len(lines) or lines[method.lineno - 2].strip()):
        raise ValueError('unknown read-only result view schema')
    return {relative: previous, result_path: {base._digest(b''.join(lines[:method.lineno - 2]))}}


def scoped_identity(root, kind, origins, base):
    """Compare only historically authenticated source bytes; never execute them."""
    root = Path(root)
    paths = (*base._COMMON, base.ADAPTER + 'conda-lock.json')
    external = {relative: base._read(root, relative) for relative in paths}
    contract, contract_raw, contract_node = _source_contract(root, base)
    if not set(paths) <= set(contract):
        raise ValueError('incomplete external computation source contract')
    # The worker is scoped by its definition graph. The identity engines are
    # bound separately. Bind every other staged source, including the guest
    # lifecycle, CAS and workspace implementation, conservatively by bytes.
    digests = {relative: base._digest(base._read(root, relative)) for relative in contract
               if relative not in {base.WORKER, 'scripts/checkpoint_identity.py', 'scripts/pip_checkpoint_identity.py'}}
    worker = base._read(root, base.WORKER)
    graph = _graph(worker, external, kind, base)
    identity = {'schema': 1, 'component': kind, 'graph': base._digest(base._canonical(graph)),
                'sources': digests, 'engine': base._digest(Path(__file__).read_bytes()),
                'graph_engine': base._digest(Path(base.__file__).read_bytes())}
    origins = {str(Path(path)): Path(path) for path in origins}
    history = [row for row in base._history(root) if row['stage'] in origins]
    # The broker always stages this identity. A direct, non-broker call has
    # a distinct identity and cannot reuse a production computation receipt.
    golden_path = root / 'golden-dependency.json'
    golden = (json.loads(base._read(root, 'golden-dependency.json'))
              if golden_path.exists() or golden_path.is_symlink() else None)
    if (root / 'checkpoint-history.json').exists() and golden is None:
        raise ValueError('missing sealed golden computation identity')
    identity['golden'] = golden
    if not history:
        return identity, []
    legacy_graph = _graph(worker, external, kind, base, legacy=True)
    legacy_sources = _legacy_external_digests(root, base, contract_raw, contract_node)
    comparisons = {}
    admitted = []
    for row in history:
        sources = row['sources']
        if row['golden'] != golden or any(
                sources.get(path) != sha and sources.get(path) not in legacy_sources.get(path, ())
                for path, sha in digests.items()):
            continue
        # The broker derives this identifier from the recorded compatibility
        # contract; it is not inferred from a receipt or a file name.
        operation = row['operation_id']
        if not isinstance(operation, str) or len(operation) != 64 or any(c not in '0123456789abcdef' for c in operation):
            raise ValueError('invalid historical preparation identity')
        path = root / row['worker']
        raw = base._read(root, row['worker'])
        if path.stat().st_uid != 0 or path.stat().st_mode & 0o222 or base._digest(raw) != sources[base.WORKER]:
            raise ValueError('historical computation source differs from its admitted identity')
        sha = sources[base.WORKER]
        if sha not in comparisons:
            try:
                comparisons[sha] = _graph(raw, external, kind, base, historical=True) == legacy_graph
            except (ValueError, KeyError, SyntaxError):
                comparisons[sha] = False
        if comparisons[sha]:
            admitted.append((origins[row['stage']], operation))
    return identity, admitted

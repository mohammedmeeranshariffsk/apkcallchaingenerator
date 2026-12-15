"""Build merged caller-context graphs around every catalogue API indicator.

Caller context is discovery evidence, not proof of sequential execution or data flow.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.callgraph import CallEdge, CallGraph
from apkcallchaingenerator.catalogue import Behaviour, IndicatorGroup
from apkcallchaingenerator.smali.parser import MethodReference


@dataclass(frozen=True)
class _IndicatorCallsite:
    role: str
    api: MethodReference
    caller: MethodReference
    edge: CallEdge


@dataclass(frozen=True)
class _CallerContext:
    indicator: _IndicatorCallsite
    methods: frozenset[MethodReference]
    edges: frozenset[CallEdge]
    depths: dict[MethodReference, int]


def _method_key(method: MethodReference) -> tuple[str, str, str]:
    return method.class_descriptor, method.name, method.descriptor


def _edge_key(edge: CallEdge) -> tuple:
    return (
        _method_key(edge.caller),
        _method_key(edge.target),
        edge.smali_file,
        edge.line_number,
        edge.opcode,
        edge.edge_kind,
    )


def _describe_method(method: MethodReference) -> str:
    return f"{method.class_descriptor}->{method.name}{method.descriptor}"


def _describe_edge(edge: CallEdge) -> dict:
    return {
        "caller": _describe_method(edge.caller),
        "callee": _describe_method(edge.target),
        "opcode": edge.opcode,
        "registers": list(edge.registers),
        "file": edge.smali_file,
        "line": edge.line_number,
        "edge_kind": edge.edge_kind,
    }


def _indicator_callsites(graph: CallGraph, behaviour: Behaviour) -> tuple[_IndicatorCallsite, ...]:
    groups = (
        ("source", behaviour.sources),
        ("transformation", behaviour.transformations),
        ("sink", behaviour.sinks),
        ("supporting", behaviour.supporting_indicators),
    )
    lookup: dict[tuple[str, str], list[str]] = defaultdict(list)
    for role, group in groups:
        for api in group.apis:
            for method_name in api.methods:
                lookup[(api.class_descriptor, method_name)].append(role)

    matches: list[_IndicatorCallsite] = []
    for edge in graph.edges:
        roles = lookup.get((edge.target.class_descriptor, edge.target.name), ())
        for role in roles:
            matches.append(
                _IndicatorCallsite(
                    role=role,
                    api=edge.target,
                    caller=edge.caller,
                    edge=edge,
                )
            )
    return tuple(sorted(
        matches,
        key=lambda item: (
            item.role,
            _method_key(item.caller),
            item.edge.smali_file,
            item.edge.line_number,
            _method_key(item.api),
        ),
    ))


def _expand_callers(
    indicator: _IndicatorCallsite,
    incoming: dict[MethodReference, tuple[CallEdge, ...]],
    defined: set[MethodReference],
    depth_limit: int,
) -> _CallerContext:
    """Expand every internal caller branch, with shortest-depth cycle suppression."""
    root = indicator.caller
    depths = {root: 0}
    selected_edges: dict[tuple, CallEdge] = {}
    queue = deque([root])

    while queue:
        current = queue.popleft()
        current_depth = depths[current]
        if current_depth >= depth_limit:
            continue
        for edge in incoming.get(current, ()):
            parent = edge.caller
            if parent not in defined:
                continue
            selected_edges[_edge_key(edge)] = edge
            next_depth = current_depth + 1
            if parent not in depths:
                depths[parent] = next_depth
                queue.append(parent)

    return _CallerContext(
        indicator=indicator,
        methods=frozenset(depths),
        edges=frozenset(selected_edges.values()),
        depths=depths,
    )


def _components(contexts: tuple[_CallerContext, ...]) -> tuple[tuple[int, ...], ...]:
    """Group contexts sharing an exact method; retain separate disconnected groups."""
    parent = list(range(len(contexts)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    owner_by_method: dict[MethodReference, int] = {}
    for index, context in enumerate(contexts):
        for method in context.methods:
            previous = owner_by_method.setdefault(method, index)
            union(index, previous)

    grouped: dict[int, list[int]] = defaultdict(list)
    for index in range(len(contexts)):
        grouped[find(index)].append(index)
    return tuple(
        tuple(indices)
        for _, indices in sorted(grouped.items(), key=lambda item: min(item[1]))
    )


def _directed_indicator_paths(
    indicator_callsites: tuple[_IndicatorCallsite, ...],
    component_methods: set[MethodReference],
    edges: Iterable[CallEdge],
    max_paths: int = 100,
) -> list[dict]:
    """Find shortest directed paths between indicator-containing methods."""
    adjacency: dict[MethodReference, list[CallEdge]] = defaultdict(list)
    for edge in edges:
        if edge.caller in component_methods and edge.target in component_methods:
            adjacency[edge.caller].append(edge)
    for method in adjacency:
        adjacency[method].sort(key=lambda edge: (_method_key(edge.target), edge.line_number))

    targets: dict[MethodReference, list[_IndicatorCallsite]] = defaultdict(list)
    for item in indicator_callsites:
        targets[item.caller].append(item)

    paths: list[dict] = []
    starts = sorted(targets, key=_method_key)
    for start in starts:
        found = {start: ((start,), ())}
        queue = deque([start])
        while queue:
            current = queue.popleft()
            methods, path_edges = found[current]
            for edge in adjacency.get(current, ()):
                target = edge.target
                if target in found:
                    continue
                next_methods = methods + (target,)
                next_edges = path_edges + (edge,)
                found[target] = (next_methods, next_edges)
                queue.append(target)
                if target in targets and target != start:
                    paths.append({
                        "from_method": _describe_method(start),
                        "to_method": _describe_method(target),
                        "methods": [_describe_method(method) for method in next_methods],
                        "edges": [_describe_edge(item) for item in next_edges],
                    })
                    if len(paths) >= max_paths:
                        return paths
    return paths




def _potential_call_chains(
    contexts: tuple[_CallerContext, ...],
    *,
    max_paths_per_indicator: int = 10,
) -> list[dict]:
    """Build bounded caller-to-indicator chains without requiring source/sink pairs."""
    routes: dict[tuple[str, ...], dict] = {}
    for context in contexts:
        goal = context.indicator.caller
        incoming: dict[MethodReference, list[CallEdge]] = defaultdict(list)
        for edge in context.edges:
            incoming[edge.target].append(edge)
        for method in incoming:
            incoming[method].sort(key=lambda edge: (_method_key(edge.caller), edge.line_number))
        paths: list[tuple[tuple[MethodReference, ...], tuple[CallEdge, ...]]] = []

        def walk_back(current, methods_reversed, edges_reversed):
            if len(paths) >= max_paths_per_indicator:
                return
            parents = [edge for edge in incoming.get(current, ()) if edge.caller not in methods_reversed]
            if not parents:
                paths.append((tuple(reversed(methods_reversed)), tuple(reversed(edges_reversed))))
                return
            for edge in parents:
                walk_back(edge.caller, methods_reversed + (edge.caller,), edges_reversed + (edge,))
                if len(paths) >= max_paths_per_indicator:
                    return

        walk_back(goal, (goal,), ())
        if not paths:
            paths.append(((goal,), ()))
        for methods, edges in paths:
            api = _describe_method(context.indicator.api)
            method_names = tuple(_describe_method(method) for method in methods)
            callsite = {
                "role": context.indicator.role,
                "api": api,
                "method": _describe_method(goal),
                "file": context.indicator.edge.smali_file,
                "line": context.indicator.edge.line_number,
                "opcode": context.indicator.edge.opcode,
            }
            route = routes.get(method_names)
            if route is None:
                route = {
                    "chain_id": 0,
                    "indicator_role": context.indicator.role,
                    "indicator_api": api,
                    "indicator_method": _describe_method(goal),
                    "methods": list(method_names),
                    "api_callsite": {
                        "api": api, "file": context.indicator.edge.smali_file,
                        "line": context.indicator.edge.line_number,
                        "opcode": context.indicator.edge.opcode,
                    },
                    "indicator_callsites": [],
                }
                routes[method_names] = route
            if callsite not in route["indicator_callsites"]:
                route["indicator_callsites"].append(callsite)
    # Interleave role/API buckets so one lexically early role cannot consume
    # the entire candidate limit. Within each bucket, preserve deterministic order.
    chains = list(routes.values())
    role_priority = {"source": 0, "transformation": 1, "sink": 2, "supporting": 3}
    for chain in chains:
        chain["indicator_callsites"].sort(
            key=lambda item: (
                role_priority.get(item["role"], 99),
                item["api"], item["file"], item["line"],
            )
        )
        primary = chain["indicator_callsites"][0]
        chain["indicator_role"] = primary["role"]
        chain["indicator_api"] = primary["api"]
        chain["indicator_method"] = primary["method"]
        chain["api_callsite"] = {
            "api": primary["api"], "file": primary["file"],
            "line": primary["line"], "opcode": primary["opcode"],
        }
    by_role: dict[str, dict[str, deque[dict]]] = defaultdict(lambda: defaultdict(deque))
    for chain in chains:
        by_role[chain["indicator_role"]][chain["indicator_api"]].append(chain)
    ordered: list[dict] = []
    role_order = ("source", "transformation", "sink", "supporting")
    api_positions = {role: 0 for role in role_order}
    while any(
        any(items for items in by_role.get(role, {}).values())
        for role in role_order
    ):
        for role in role_order:
            api_buckets = by_role.get(role, {})
            active_apis = sorted(api for api, items in api_buckets.items() if items)
            if not active_apis:
                continue
            position = api_positions[role] % len(active_apis)
            api = active_apis[position]
            ordered.append(api_buckets[api].popleft())
            api_positions[role] += 1
    for index, chain in enumerate(ordered, start=1):
        chain["chain_id"] = index
    return ordered


def build_caller_context_report(
    graph: CallGraph,
    behaviour: Behaviour,
    *,
    caller_depth: int = 5,
    static_indicators: Iterable[object] = (),
) -> dict:
    """Discover all API indicators, expand callers, and merge overlapping contexts."""
    if caller_depth < 0:
        raise ValueError("caller_depth cannot be negative.")

    indicator_callsites = _indicator_callsites(graph, behaviour)
    defined = set(graph.defined_methods)
    incoming_lists: dict[MethodReference, list[CallEdge]] = defaultdict(list)
    for edge in graph.edges:
        if edge.caller in defined and edge.target in defined:
            incoming_lists[edge.target].append(edge)
    incoming = {
        method: tuple(sorted(edges, key=lambda edge: (_method_key(edge.caller), edge.line_number)))
        for method, edges in incoming_lists.items()
    }

    contexts = tuple(
        _expand_callers(item, incoming, defined, caller_depth)
        for item in indicator_callsites
    )
    merged_components = []
    for component_index, indices in enumerate(_components(contexts), start=1):
        component_contexts = [contexts[index] for index in indices]
        component_methods = set().union(*(context.methods for context in component_contexts))
        component_edges = {
            _edge_key(edge): edge
            for context in component_contexts
            for edge in context.edges
        }
        method_counts: dict[MethodReference, int] = defaultdict(int)
        for context in component_contexts:
            for method in context.methods:
                method_counts[method] += 1
        shared_methods = sorted(
            (method for method, count in method_counts.items() if count > 1),
            key=_method_key,
        )
        component_indicators = tuple(context.indicator for context in component_contexts)
        directed_paths = _directed_indicator_paths(
            component_indicators, component_methods, component_edges.values()
        )
        merged_components.append({
            "component_id": component_index,
            "relationship": (
                "connected_indicator_methods"
                if directed_paths
                else "shared_context_only"
                if len(component_indicators) > 1
                else "single_indicator_context"
            ),
            "indicator_count": len(component_indicators),
            "indicators": [
                {
                    "role": item.role,
                    "api": _describe_method(item.api),
                    "containing_method": _describe_method(item.caller),
                    "file": item.edge.smali_file,
                    "line": item.edge.line_number,
                    "opcode": item.edge.opcode,
                }
                for item in component_indicators
            ],
            "caller_contexts": [
                {
                    "indicator": {
                        "role": context.indicator.role,
                        "api": _describe_method(context.indicator.api),
                        "containing_method": _describe_method(context.indicator.caller),
                        "file": context.indicator.edge.smali_file,
                        "line": context.indicator.edge.line_number,
                    },
                    "methods": [
                        {
                            "method": _describe_method(method),
                            "caller_depth": context.depths[method],
                        }
                        for method in sorted(context.methods, key=_method_key)
                    ],
                    "edges": [
                        _describe_edge(edge)
                        for edge in sorted(context.edges, key=_edge_key)
                    ],
                }
                for context in component_contexts
            ],
            "shared_methods": [_describe_method(method) for method in shared_methods],
            "methods": [
                {
                    "method": _describe_method(method),
                    "minimum_caller_depth": min(
                        context.depths[method]
                        for context in component_contexts
                        if method in context.depths
                    ),
                }
                for method in sorted(component_methods, key=_method_key)
            ],
            "edges": [
                _describe_edge(edge)
                for edge in sorted(component_edges.values(), key=_edge_key)
            ],
            "directed_indicator_paths": directed_paths,
        })

    matched_indicator_keys = {
        (item.role, item.api.class_descriptor, item.api.name)
        for item in indicator_callsites
    }
    catalogue_apis_without_callsites = []
    for role, group in (
        ("source", behaviour.sources),
        ("transformation", behaviour.transformations),
        ("sink", behaviour.sinks),
        ("supporting", behaviour.supporting_indicators),
    ):
        for api in group.apis:
            for method_name in api.methods:
                if (role, api.class_descriptor, method_name) not in matched_indicator_keys:
                    catalogue_apis_without_callsites.append({
                        "role": role,
                        "class": api.class_descriptor,
                        "method": method_name,
                    })

    static_matches = [
        {
            "role": getattr(item, "role", ""),
            "kind": getattr(item, "kind", ""),
            "value": getattr(item, "value", ""),
            "file": getattr(item, "file", ""),
            "line": getattr(item, "line_number", 0),
            "note": "Static context only; not a method callsite.",
        }
        for item in static_indicators
    ]
    role_counts = {
        role: sum(item.role == role for item in indicator_callsites)
        for role in ("source", "transformation", "sink", "supporting")
    }
    return {
        "behaviour_key": behaviour.key,
        "behaviour_title": behaviour.title,
        "caller_depth": caller_depth,
        "indicator_callsite_count": len(indicator_callsites),
        "indicator_counts_by_role": role_counts,
        "caller_context_count": len(contexts),
        "merged_component_count": len(merged_components),
        "potential_call_chains": _potential_call_chains(contexts),
        "catalogue_apis_without_callsites": catalogue_apis_without_callsites,
        "static_indicators": static_matches,
        "components": merged_components,
        "analysis_scope": (
            "API indicator callsites are located by exact declaring class and method name. "
            "Caller expansion follows internal caller-to-callee graph edges and preserves "
            "alternate branches. Shared ancestors indicate shared context, not sequential "
            "execution. Directed paths indicate method-call reachability only, not register-level "
            "data flow, runtime execution, or malicious intent. Manifest permissions and string "
            "matches are retained as static context and are not treated as callsites."
        ),
    }

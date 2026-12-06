"""Catalogue-driven interprocedural may-taint analysis over parsed Smali."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Iterable, Mapping
import re

from apkcallchaingenerator.catalogue.loader import ApiIndicator, Behaviour
from apkcallchaingenerator.dataflow.cfg import build_control_flow_graph
from apkcallchaingenerator.dataflow.evidence import DataFlowEvidence, EvidenceStep, FlowRelation, location_for
from apkcallchaingenerator.dataflow.heap import FieldLocation, HeapTaint
from apkcallchaingenerator.dataflow.interprocedural import (
    canonicalize_register, map_invocation_arguments,
)
from apkcallchaingenerator.smali.parser import Invocation, MethodDefinition, MethodReference, SmaliInstruction

_MOVE_RESULTS = {"move-result", "move-result-object", "move-result-wide"}
_COLLECTION_PUT = {"put", "putAll", "add", "addAll", "set", "append"}
_COLLECTION_GET = {"get", "getOrDefault", "getAt", "elementAt"}
_COLLECTION_OWNERS = (
    "Ljava/util/Map;", "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;",
    "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;",
    "Ljava/util/Collection;", "Ljava/util/Set;", "Ljava/util/HashSet;",
    "Ljava/util/Vector;", "Ljava/util/Hashtable;", "Ljava/util/TreeMap;",
    "Ljava/util/TreeSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/ArrayDeque;",
    "Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/concurrent/CopyOnWriteArrayList;",
    "Landroid/util/ArrayMap;", "Landroid/util/SparseArray;",
    "Landroid/util/LongSparseArray;", "Landroid/util/SparseBooleanArray;",
)
_FIELD_RE = re.compile(r"^(L[^;]+;)->([^:]+):(.+)$")


@dataclass(frozen=True)
class SinkFlow:
    behaviour: str
    source_step_id: str
    sink_step_id: str
    evidence: DataFlowEvidence
    classification: str = "data_flow_supported"


@dataclass(frozen=True)
class SourceToSinkResult:
    behaviour: str
    flows: tuple[SinkFlow, ...]
    source_count: int
    sink_count: int
    unresolved_calls: tuple[str, ...]
    iterations: int
    converged: bool
    limitations: tuple[str, ...] = (
        "May-taint indicates possible static propagation, not runtime execution.",
        "Reflection, JNI/native code, callbacks, and implicit platform flows are unresolved.",
        "Exception-handler and switch-payload edges depend on parser metadata.",
        "Heap identity is a conservative receiver-token abstraction, not points-to analysis.",
        "Method summaries are context-insensitive and merge taint from different callsites.",
        "Collection and array summaries do not preserve precise key or index relationships.",
    )


@dataclass
class _MethodState:
    returned: frozenset[str] = frozenset()
    steps: dict[str, EvidenceStep] = field(default_factory=dict)
    sink_sources: dict[str, tuple[EvidenceStep, frozenset[str]]] = field(default_factory=dict)
    callee_inputs: dict[MethodReference, dict[str, set[str]]] = field(default_factory=dict)
    unresolved: set[str] = field(default_factory=set)


def _api_match(indicators: Iterable[ApiIndicator], invocation: Invocation) -> ApiIndicator | None:
    return next((api for api in indicators
                 if api.class_descriptor == invocation.target.class_descriptor
                 and invocation.target.name in api.methods), None)


def _is_collection_api(invocation: Invocation) -> bool:
    return invocation.target.class_descriptor.startswith(_COLLECTION_OWNERS)


def _field_location(operand: str, receiver: str | None) -> FieldLocation | None:
    match = _FIELD_RE.match(operand.strip())
    if not match:
        return None
    owner, name, descriptor = match.groups()
    return FieldLocation(owner, name, descriptor, receiver)


def _step(method, instruction, step_id, relation, description, inputs=(), registers=()):
    return EvidenceStep(
        step_id=step_id,
        relation=relation,
        location=location_for(method, instruction.line_number, tuple(registers)),
        description=description,
        input_step_ids=tuple(sorted(set(inputs))),
        certainty="may",
    )


def _merge(states):
    merged = defaultdict(set)
    for state in states:
        for register, origins in state.items():
            merged[register].update(origins)
    return {register: frozenset(origins) for register, origins in merged.items() if origins}


def _can_reach(start, target, successors):
    pending = [start]
    visited = set()
    while pending:
        current = pending.pop()
        if current == target:
            return True
        if current in visited:
            continue
        visited.add(current)
        pending.extend(successors.get(current, ()) - visited)
    return False


def _analyze_method(method, entry_taint, return_summaries, definitions, behaviour, heap):
    instructions = method.instructions

    def canonical(register):
        return canonicalize_register(register, method)

    entry_taint = {canonical(register): origins for register, origins in entry_taint.items()}
    invocations = {item.line_number: item for item in method.invocations}
    label_indexes = {
        item.operands[0]: index
        for index, item in enumerate(instructions)
        if item.opcode == "label" and item.operands
    }
    payloads = dict(method.switch_payloads)
    switch_targets = {}
    for index, item in enumerate(instructions):
        if item.opcode in {"packed-switch", "sparse-switch"} and item.operands:
            switch_targets[index] = payloads.get(item.operands[-1], ())
    exception_edges = defaultdict(list)
    for start_label, end_label, handler_label in method.exception_regions:
        start_index = label_indexes.get(start_label)
        end_index = label_indexes.get(end_label)
        if start_index is None or end_index is None:
            continue
        for protected_index in range(start_index + 1, end_index):
            if instructions[protected_index].opcode != "label":
                exception_edges[protected_index].append(handler_label)
    cfg = build_control_flow_graph(
        instructions, switch_targets=switch_targets, exception_edges=exception_edges
    )
    result = _MethodState()
    if cfg.entry is None:
        return result

    incoming = {index: {} for index in cfg.reachable}
    outgoing = {index: {} for index in cfg.reachable}
    work = deque(sorted(cfg.reachable))
    queued = set(cfg.reachable)
    tainted_returns = {}

    while work:
        index = work.popleft()
        queued.discard(index)
        state = _merge(outgoing.get(p, {}) for p in cfg.predecessors[index])
        if index == cfg.entry and entry_taint:
            entry = {reg: frozenset(origins) for reg, origins in entry_taint.items()}
            state = _merge((state, entry))
        incoming[index] = state
        item = instructions[index]
        op = item.opcode
        operands = tuple(
            canonical(value.strip()) if re.match(r"^[vp]\d+$", value.strip()) else value.strip()
            for value in item.operands
        )
        next_state = dict(state)
        invocation = invocations.get(item.line_number)

        if invocation is not None:
            target = invocation.target
            regs = invocation.registers
            from apkcallchaingenerator.dataflow.interprocedural import _expand_invocation_registers
            regs = tuple(canonical(register) for register in _expand_invocation_registers(regs))
            static = invocation.opcode.startswith("invoke-static")
            args = regs if static else regs[1:]
            receiver = None if static or not regs else regs[0]
            origins_by_arg = [state.get(reg, frozenset()) for reg in args]
            all_origins = frozenset().union(*origins_by_arg) if origins_by_arg else frozenset()

            source = _api_match(behaviour.sources.apis, invocation)
            transform = _api_match(behaviour.transformations.apis, invocation)
            sink = _api_match(behaviour.sinks.apis, invocation)

            if source and (source.return_tainted or source.tainted_arguments):
                source_id = f"{method.smali_file}:{item.line_number}:source"
                source_registers = tuple(
                    args[arg_index] for arg_index in source.tainted_arguments
                    if 0 <= arg_index < len(args)
                )
                result.steps[source_id] = _step(
                    method, item, source_id, FlowRelation.SOURCE,
                    f"Configured source API {target.class_descriptor}->{target.name}",
                    registers=regs,
                )
                if source.return_tainted:
                    tainted_returns[item.line_number] = frozenset({source_id})
                for source_register in source_registers:
                    next_state[source_register] = next_state.get(source_register, frozenset()) | {source_id}

            transform_origins = all_origins | (
                state.get(receiver, frozenset()) if receiver is not None else frozenset()
            )
            if transform and (transform.return_tainted or transform.mutates_receiver) and transform_origins:
                step_id = f"{method.smali_file}:{item.line_number}:transform"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.TRANSFORMATION,
                    f"Configured transformation {target.class_descriptor}->{target.name}",
                    transform_origins, regs,
                )
                if transform.return_tainted:
                    tainted_returns[item.line_number] = transform_origins | {step_id}
                if receiver is not None and transform.mutates_receiver:
                    next_state[receiver] = next_state.get(receiver, frozenset()) | transform_origins
                    return_type = target.descriptor.split(")", 1)[-1]
                    if return_type == target.class_descriptor:
                        tainted_returns[item.line_number] = transform_origins | {step_id}

            if _is_collection_api(invocation) and target.name in _COLLECTION_PUT and receiver and all_origins:
                heap.store_collection(receiver, True, origins=all_origins)
                step_id = f"{method.smali_file}:{item.line_number}:collection-store"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.COLLECTION_STORE,
                    "Tainted value stored in a collection receiver", all_origins, regs,
                )
            elif _is_collection_api(invocation) and target.name in _COLLECTION_GET and receiver and heap.load_collection(receiver):
                origins = heap.load_collection_origins(receiver)
                step_id = f"{method.smali_file}:{item.line_number}:collection-load"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.COLLECTION_LOAD,
                    "Value loaded from a collection containing tainted data", origins, regs,
                )
                tainted_returns[item.line_number] = origins or frozenset({step_id})

            configured_sink_arguments = (
                sink.sink_arguments_for(target.descriptor) if sink is not None else ()
            )
            if sink and configured_sink_arguments:
                sink_origins = set()
                sink_registers = []
                for arg_index in configured_sink_arguments:
                    if 0 <= arg_index < len(args):
                        sink_registers.append(args[arg_index])
                        sink_origins.update(state.get(args[arg_index], ()))
                if sink_origins:
                    sink_id = f"{method.smali_file}:{item.line_number}:sink"
                    sink_step = _step(
                        method, item, sink_id, FlowRelation.SINK,
                        f"Configured sink argument(s) of {target.class_descriptor}->{target.name}",
                        sink_origins, sink_registers,
                    )
                    result.sink_sources[sink_id] = (sink_step, frozenset(sink_origins))
                    result.steps[sink_id] = sink_step
                    for branch_index in cfg.executable:
                        branch = instructions[branch_index]
                        is_branch = (
                            branch.opcode.startswith("if-")
                            or branch.opcode in {"packed-switch", "sparse-switch"}
                        )
                        branch_successors = cfg.successors[branch_index]
                        if not is_branch or len(branch_successors) < 2:
                            continue
                        reachability = [
                            _can_reach(successor, index, cfg.successors)
                            for successor in branch_successors
                        ]
                        if any(reachability) and not all(reachability):
                            control_id = f"{method.smali_file}:{branch.line_number}:control"
                            result.steps[control_id] = _step(
                                method, branch, control_id, FlowRelation.CONTROL_FLOW,
                                "Branch outcome controls whether this sink instruction is reachable",
                                sink_origins,
                                tuple(value for value in branch.operands
                                      if re.match(r"^[vp]\d+$", value.strip())),
                            )

            callee = definitions.get(target)
            if callee is not None:
                try:
                    for binding in map_invocation_arguments(invocation, callee):
                        if binding.is_receiver:
                            continue
                        bound_origins = frozenset().union(*(
                            state.get(canonical(register), frozenset()) for register in binding.caller_registers
                        ))
                        if bound_origins:
                            callee_map = result.callee_inputs.setdefault(target, {})
                            for callee_register in binding.callee_registers:
                                callee_map.setdefault(canonicalize_register(callee_register, callee), set()).update(bound_origins)
                            step_id = f"{method.smali_file}:{item.line_number}:arg:{binding.parameter_index}"
                            result.steps[step_id] = _step(
                                method, item, step_id, FlowRelation.ARGUMENT,
                                f"Tainted value passed to parameter {binding.parameter_index}",
                                bound_origins, binding.caller_registers,
                            )
                    if return_summaries.get(target):
                        tainted_returns[item.line_number] = frozenset(return_summaries[target])
                except ValueError:
                    result.unresolved.add(f"{method.method.name}@{item.line_number}: argument mapping failed for {target}")
            elif all_origins and target not in definitions:
                has_summary = (
                    source is not None or transform is not None or sink is not None
                    or (_is_collection_api(invocation)
                        and target.name in (_COLLECTION_PUT | _COLLECTION_GET))
                )
                if not has_summary:
                    result.unresolved.add(
                        f"{method.method.name}@{item.line_number}: external call {target}"
                    )



        elif op in _MOVE_RESULTS and operands:
            destination = operands[0].strip()
            previous = next((instructions[p] for p in cfg.predecessors[index]
                             if instructions[p].opcode.startswith("invoke-")), None)
            if previous is None:
                previous = next((x for x in reversed(instructions[:index])
                                 if x.opcode.startswith("invoke-")), None)
            origins = tainted_returns.get(previous.line_number, frozenset()) if previous else frozenset()
            if origins:
                step_id = f"{method.smali_file}:{item.line_number}:move-result"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.REGISTER_COPY,
                    "Tainted invocation result assigned to a register", origins, (destination,),
                )
                next_state[destination] = origins
            else:
                next_state.pop(destination, None)

        elif op.startswith("move") and len(operands) >= 2:
            destination, source = operands[0].strip(), operands[1].strip()
            if source in state:
                next_state[destination] = state[source]
                step_id = f"{method.smali_file}:{item.line_number}:move"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.REGISTER_COPY,
                    "Taint copied between registers", state[source], (source, destination),
                )
            else:
                next_state.pop(destination, None)

        elif op.startswith(("iget", "sget")) and operands:
            destination = operands[0].strip()
            receiver = operands[1].strip() if op.startswith("iget") and len(operands) > 1 else None
            location = _field_location(operands[-1], receiver)
            if location and heap.read_field(location):
                origins = heap.read_field_origins(location)
                step_id = f"{method.smali_file}:{item.line_number}:field-read"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.FIELD_READ,
                    "Tainted value loaded from a field", origins, (destination,),
                )
                next_state[destination] = origins or frozenset({step_id})
            else:
                next_state.pop(destination, None)

        elif op.startswith(("iput", "sput")) and len(operands) >= 2:
            value = operands[0].strip()
            receiver = operands[1].strip() if op.startswith("iput") else None
            location = _field_location(operands[-1], receiver)
            if location:
                origins = state.get(value, frozenset())
                heap.write_field(location, bool(origins), origins)
                if origins:
                    step_id = f"{method.smali_file}:{item.line_number}:field-write"
                    result.steps[step_id] = _step(
                        method, item, step_id, FlowRelation.FIELD_WRITE,
                        "Tainted value written to a field", origins, (value,),
                    )

        elif op.startswith("aput") and len(operands) >= 2:
            value, array = operands[0].strip(), operands[1].strip()
            if state.get(value):
                origins = state.get(value, frozenset())
                heap.store_collection(array, True, origins=origins)
                step_id = f"{method.smali_file}:{item.line_number}:array-store"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.ARRAY_STORE,
                    "Tainted value stored in an array element", origins, (value, array),
                )
        elif op.startswith("aget") and len(operands) >= 2:
            destination, array = operands[0].strip(), operands[1].strip()
            if heap.load_collection(array):
                origins = heap.load_collection_origins(array) or state.get(array, frozenset()) or frozenset({"heap:array"})
                step_id = f"{method.smali_file}:{item.line_number}:array-load"
                result.steps[step_id] = _step(
                    method, item, step_id, FlowRelation.ARRAY_LOAD,
                    "Tainted value loaded from an array element", origins, (destination, array),
                )
                next_state[destination] = origins
            else:
                next_state.pop(destination, None)

        elif op.startswith("return") and operands:
            register = operands[0].strip()
            if register in state:
                return_id = f"{method.smali_file}:{item.line_number}:return"
                result.steps[return_id] = _step(
                    method, item, return_id, FlowRelation.RETURN,
                    "Tainted value returned from this method",
                    state[register], (register,),
                )
                result.returned = result.returned | state[register] | {return_id}

        elif op == "check-cast" and operands:
            register = operands[0].strip()
            if register in state:
                next_state[register] = state[register]
        elif op.startswith(("add-", "sub-", "mul-", "div-", "rem-", "and-", "or-", "xor-")) and operands:
            destination = operands[0].strip()
            origins = frozenset().union(*(state.get(x.strip(), frozenset()) for x in operands[1:]))
            if origins:
                next_state[destination] = origins
            else:
                next_state.pop(destination, None)
        elif op.startswith(("const", "new-instance", "new-array")) and operands:
            next_state.pop(operands[0].strip(), None)

        if next_state != outgoing[index]:
            outgoing[index] = next_state
            for successor in cfg.successors[index] & cfg.reachable:
                if successor not in queued:
                    work.append(successor)
                    queued.add(successor)

    return result


def analyze_source_to_sink(methods: Iterable[MethodDefinition], behaviour: Behaviour,
                           *, max_iterations: int = 50) -> SourceToSinkResult:
    """Compute a bounded fixed point over method parameters, returns, and heap."""
    if max_iterations < 1:
        raise ValueError("max_iterations must be at least 1")
    definitions = {method.method: method for method in methods}
    entry_taints = defaultdict(dict)
    return_summaries = defaultdict(set)
    heap = HeapTaint()
    states = {}
    unresolved = set()
    changed = True
    iteration = 0

    while changed and iteration < max_iterations:
        changed = False
        iteration += 1
        for reference, method in definitions.items():
            heap_revision = heap.revision
            state = _analyze_method(method, entry_taints[reference], return_summaries,
                                    definitions, behaviour, heap)
            if heap.revision != heap_revision:
                changed = True
            old = states.get(reference)
            before_return = len(return_summaries[reference])
            return_summaries[reference].update(state.returned)
            if len(return_summaries[reference]) != before_return:
                changed = True
            for callee, register_origins in state.callee_inputs.items():
                for register, origins in register_origins.items():
                    before = len(entry_taints[callee].get(register, set()))
                    entry_taints[callee].setdefault(register, set()).update(origins)
                    if len(entry_taints[callee][register]) != before:
                        changed = True
            states[reference] = state
            unresolved.update(state.unresolved)

    source_steps = {
        step_id: step
        for state in states.values()
        for step_id, step in state.steps.items()
        if step.relation == FlowRelation.SOURCE
    }
    flows = []
    for state in states.values():
        for sink_id, (sink_step, origins) in state.sink_sources.items():
            for origin in origins:
                source = source_steps.get(origin)
                if source is None:
                    continue
                trace = [source]
                trace.extend(step for other in states.values()
                             for step in other.steps.values()
                             if origin in step.input_step_ids)
                trace.append(sink_step)
                evidence = DataFlowEvidence(
                    behaviour=behaviour.key,
                    source=source,
                    sink=sink_step,
                    steps=tuple({step.step_id: step for step in trace}.values()),
                )
                flows.append(SinkFlow(behaviour.key, origin, sink_id, evidence))

    unique = {(flow.source_step_id, flow.sink_step_id): flow for flow in flows}
    return SourceToSinkResult(
        behaviour=behaviour.key,
        flows=tuple(unique[key] for key in sorted(unique)),
        source_count=len(source_steps),
        sink_count=sum(len(state.sink_sources) for state in states.values()),
        unresolved_calls=tuple(sorted(unresolved)),
        iterations=iteration,
        converged=not changed,
    )

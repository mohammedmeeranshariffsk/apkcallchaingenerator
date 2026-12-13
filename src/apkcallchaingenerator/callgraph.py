"""Build a method-level directed call graph from extracted Smali methods."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Literal

from apkcallchaingenerator.smali.parser import (
    MethodDefinition,
    MethodReference,
)


_THREAD_CLASS = "Ljava/lang/Thread;"
_RUNNABLE_INTERFACE = "Ljava/lang/Runnable;"


@dataclass(frozen=True)
class CallEdge:
    """One direct invocation or statically inferred callback dispatch."""

    caller: MethodReference
    target: MethodReference
    opcode: str
    registers: tuple[str, ...]
    smali_file: str
    line_number: int
    edge_kind: Literal["direct", "callback"] = "direct"


@dataclass(frozen=True)
class CallGraph:
    """Directed graph containing defined methods and all referenced callees."""

    nodes: tuple[MethodReference, ...]
    edges: tuple[CallEdge, ...]
    defined_methods: tuple[MethodReference, ...]

    @property
    def internal_edges(self) -> tuple[CallEdge, ...]:
        """Edges whose target method has a definition in the extracted APK."""
        defined = set(self.defined_methods)
        return tuple(edge for edge in self.edges if edge.target in defined)

    @property
    def external_edges(self) -> tuple[CallEdge, ...]:
        """Edges whose target method has no definition in the extracted APK."""
        defined = set(self.defined_methods)
        return tuple(edge for edge in self.edges if edge.target not in defined)


def _method_sort_key(method: MethodReference) -> tuple[str, str, str]:
    return method.class_descriptor, method.name, method.descriptor


def _parameter_descriptors(descriptor: str) -> tuple[str, ...]:
    """Return parameter types from a JVM method descriptor."""
    parameters: list[str] = []
    index = 1
    while index < len(descriptor) and descriptor[index] != ")":
        start = index
        while descriptor[index] == "[":
            index += 1
        if descriptor[index] == "L":
            index = descriptor.index(";", index) + 1
        else:
            index += 1
        parameters.append(descriptor[start:index])
    return tuple(parameters)


def _expanded_registers(registers: tuple[str, ...]) -> tuple[str, ...]:
    """Expand an invoke/range register operand for callback argument matching."""
    expanded: list[str] = []
    for register in registers:
        if " .. " not in register:
            expanded.append(register)
            continue
        first, last = register.split(" .. ", 1)
        if len(first) < 2 or first[0] != last[0]:
            expanded.append(register)
            continue
        try:
            start, end = int(first[1:]), int(last[1:])
        except ValueError:
            expanded.append(register)
            continue
        if end < start:
            expanded.append(register)
            continue
        expanded.extend(f"{first[0]}{number}" for number in range(start, end + 1))
    return tuple(expanded)


def _callback_edges(
    definitions: tuple[MethodDefinition, ...],
    defined_methods: tuple[MethodReference, ...],
) -> list[CallEdge]:
    """Resolve Thread(Runnable).start() to the concrete Runnable.run() method."""
    runnable_classes = {
        definition.method.class_descriptor
        for definition in definitions
        if _RUNNABLE_INTERFACE in definition.implemented_interfaces
    }
    runnable_methods = {
        method.class_descriptor: method
        for method in defined_methods
        if method.class_descriptor in runnable_classes
        and method.name == "run"
        and method.descriptor == "()V"
    }
    inferred: list[CallEdge] = []

    for definition in definitions:
        invocations = {
            invocation.line_number: invocation
            for invocation in definition.invocations
        }
        object_classes: dict[str, str] = {}
        thread_runnables: dict[str, str] = {}

        for instruction in definition.instructions:
            opcode = instruction.opcode
            operands = instruction.operands
            if opcode == "new-instance" and len(operands) >= 2:
                destination, class_descriptor = operands[:2]
                object_classes[destination] = class_descriptor
                thread_runnables.pop(destination, None)
                continue

            if opcode.startswith("move-object") and len(operands) >= 2:
                destination, source = operands[:2]
                if source in object_classes:
                    object_classes[destination] = object_classes[source]
                else:
                    object_classes.pop(destination, None)
                if source in thread_runnables:
                    thread_runnables[destination] = thread_runnables[source]
                else:
                    thread_runnables.pop(destination, None)
                continue

            invocation = invocations.get(instruction.line_number)
            if invocation is not None:
                registers = _expanded_registers(invocation.registers)
                if (
                    invocation.target.class_descriptor == _THREAD_CLASS
                    and invocation.target.name == "<init>"
                    and registers
                ):
                    parameter_types = _parameter_descriptors(
                        invocation.target.descriptor
                    )
                    register_index = 1
                    for parameter_type in parameter_types:
                        if parameter_type == _RUNNABLE_INTERFACE:
                            if register_index < len(registers):
                                runnable_class = object_classes.get(
                                    registers[register_index]
                                )
                                if runnable_class in runnable_methods:
                                    thread_runnables[registers[0]] = runnable_class
                            break
                        register_index += 2 if parameter_type in {"J", "D"} else 1
                elif (
                    invocation.target.class_descriptor == _THREAD_CLASS
                    and invocation.target.name == "start"
                    and registers
                ):
                    runnable_class = thread_runnables.get(registers[0])
                    runnable_method = runnable_methods.get(runnable_class or "")
                    if runnable_method is not None:
                        inferred.append(
                            CallEdge(
                                caller=definition.method,
                                target=runnable_method,
                                opcode=invocation.opcode,
                                registers=invocation.registers,
                                smali_file=definition.smali_file,
                                line_number=invocation.line_number,
                                edge_kind="callback",
                            )
                        )
                continue

            if not operands or opcode in {
                "label",
                "nop",
                "check-cast",
            } or opcode.startswith(
                (
                    "if-",
                    "return",
                    "throw",
                    "monitor-",
                    "iput",
                    "sput",
                    "aput",
                    "goto",
                    "packed-switch",
                    "sparse-switch",
                    "fill-array-data",
                )
            ):
                continue
            destination = operands[0]
            object_classes.pop(destination, None)
            thread_runnables.pop(destination, None)

    return inferred


def build_call_graph(methods: Iterable[MethodDefinition]) -> CallGraph:
    """Build caller-to-callee edges, retaining invocation and source locations.

    Every invoke instruction creates a direct edge, including calls to Android
    and Java APIs whose implementations are not present in the APK. Supported
    Thread/Runnable dispatch patterns add separately classified callback edges.
    External API targets remain graph nodes and are classified as external edges.
    """
    definitions = tuple(methods)
    defined_methods = tuple(sorted({item.method for item in definitions}, key=_method_sort_key))
    nodes = set(defined_methods)
    edges: list[CallEdge] = []

    for definition in definitions:
        for invocation in definition.invocations:
            nodes.add(invocation.target)
            edges.append(
                CallEdge(
                    caller=definition.method,
                    target=invocation.target,
                    opcode=invocation.opcode,
                    registers=invocation.registers,
                    smali_file=definition.smali_file,
                    line_number=invocation.line_number,
                )
            )

    edges.extend(_callback_edges(definitions, defined_methods))
    nodes.update(edge.target for edge in edges)
    ordered_nodes = tuple(sorted(nodes, key=_method_sort_key))
    return CallGraph(
        nodes=ordered_nodes,
        edges=tuple(edges),
        defined_methods=defined_methods,
    )

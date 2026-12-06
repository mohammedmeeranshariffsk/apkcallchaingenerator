"""Build a method-level directed call graph from extracted Smali methods."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from apkcallchaingenerator.smali.parser import MethodDefinition, MethodReference


@dataclass(frozen=True)
class CallEdge:
    """One invocation from a caller method to its referenced target method."""

    caller: MethodReference
    target: MethodReference
    opcode: str
    registers: tuple[str, ...]
    smali_file: str
    line_number: int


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


def build_call_graph(methods: Iterable[MethodDefinition]) -> CallGraph:
    """Build caller-to-callee edges, retaining invocation and source locations.

    Every invoke instruction creates an edge, including calls to Android and
    Java APIs whose implementations are not present in the APK. Such targets
    remain graph nodes and are classified as external edges.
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

    ordered_nodes = tuple(sorted(nodes, key=_method_sort_key))
    return CallGraph(
        nodes=ordered_nodes,
        edges=tuple(edges),
        defined_methods=defined_methods,
    )

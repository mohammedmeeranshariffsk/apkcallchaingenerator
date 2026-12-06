"""Static data-flow analysis components."""

from apkcallchaingenerator.dataflow.cfg import ControlFlowGraph, build_control_flow_graph
from apkcallchaingenerator.dataflow.evidence import (
    DataFlowEvidence,
    EvidenceLocation,
    EvidenceStep,
    FlowRelation,
)
from apkcallchaingenerator.dataflow.heap import (
    CollectionLocation,
    FieldLocation,
    HeapTaint,
)
from apkcallchaingenerator.dataflow.interprocedural import (
    ArgumentRegisterBinding,
    map_invocation_arguments,
)
from apkcallchaingenerator.dataflow.registers import (
    RegisterTaintResult,
    RegisterTaintStep,
    analyze_register_taint,
)

__all__ = [
    "ArgumentRegisterBinding",
    "CollectionLocation",
    "ControlFlowGraph",
    "DataFlowEvidence",
    "EvidenceLocation",
    "EvidenceStep",
    "FieldLocation",
    "FlowRelation",
    "HeapTaint",
    "RegisterTaintResult",
    "RegisterTaintStep",
    "analyze_register_taint",
    "build_control_flow_graph",
    "map_invocation_arguments",
]

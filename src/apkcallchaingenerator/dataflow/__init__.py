"""Static data-flow analysis components."""

from apkcallchaingenerator.dataflow.cfg import ControlFlowGraph, build_control_flow_graph
from apkcallchaingenerator.dataflow.evidence import (
    DataFlowEvidence,
    EvidenceLocation,
    EvidenceSnippet,
    EvidenceStep,
    FlowRelation,
    extract_relevant_instructions,
)
from apkcallchaingenerator.dataflow.engine import (
    SinkFlow,
    SourceToSinkResult,
    analyze_source_to_sink,
)
from apkcallchaingenerator.dataflow.heap import (
    CollectionLocation,
    FieldLocation,
    HeapTaint,
)
from apkcallchaingenerator.dataflow.interprocedural import (
    ArgumentRegisterBinding,
    canonicalize_register,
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
    "EvidenceSnippet",
    "EvidenceStep",
    "FieldLocation",
    "FlowRelation",
    "HeapTaint",
    "RegisterTaintResult",
    "RegisterTaintStep",
    "SinkFlow",
    "SourceToSinkResult",
    "analyze_register_taint",
    "analyze_source_to_sink",
    "build_control_flow_graph",
    "canonicalize_register",
    "extract_relevant_instructions",
    "map_invocation_arguments",
]

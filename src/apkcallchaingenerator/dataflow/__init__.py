"""Static data-flow analysis components."""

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
    "RegisterTaintResult",
    "RegisterTaintStep",
    "analyze_register_taint",
    "map_invocation_arguments",
]

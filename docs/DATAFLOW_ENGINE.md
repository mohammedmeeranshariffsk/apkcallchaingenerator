# Data-flow engine

## Purpose

The data-flow engine is behaviour-independent. A behaviour catalogue declares source APIs, taint-preserving transformations, and sink argument positions. The same engine can analyse SMS, contacts, location, credentials, or another category when its catalogue entry supplies the relevant API semantics.

API matches and call-graph paths are candidate signals. A data-flow-supported result is emitted only when the analysis propagates a configured source origin into a configured sink argument.

## Catalogue semantics

Each API entry supports:

- `return_tainted: true`: the invocation's return value carries a new source origin or preserves input taint for a configured transformation.
- `tainted_arguments: [0, ...]`: zero-based logical argument indexes (the receiver is excluded) that are source values.
- `sink_arguments: [0, ...]`: zero-based logical argument indexes that receive data at a sink.
- `mutates_receiver: true`: a transformation updates the receiver and preserves its taint.
- `methods`: method names owned by the declared class descriptor.

For overloaded APIs with different argument positions, use `sink_arguments_by_descriptor` keyed by the full method descriptor. The engine does not guess an argument position for an overload without a matching configuration.

Example:

```yaml
sources:
  apis:
    - class: Landroid/database/Cursor;
      methods: [getString]
      return_tainted: true
sinks:
  apis:
    - class: Ljava/io/OutputStream;
      methods: [write]
      sink_arguments: [0]
```

## Analysis stages

1. Parse Smali methods, invocation sites, register frames, switch payloads, and exception regions.
2. Build the method call graph and catalogue indicator matches.
3. Build per-method CFGs; branch joins use may-taint union and loops use a finite worklist.
4. Propagate source origins through registers, configured transformations, method parameters, and return values.
5. Track static/instance field writes and reads, collection operations, and array stores/loads using receiver/field summaries.
6. Iterate across methods and heap facts until a fixed point or the configured iteration limit.
7. Check configured sink arguments, record branch guards, and package source-linked evidence.
8. Rank candidate call routes with a separate bonus for matching data-flow evidence and extract small instruction windows.

## Python API

```python
from apkcallchaingenerator.catalogue import load_catalogue
from apkcallchaingenerator.pipeline import analyze_methods
from apkcallchaingenerator.smali import extract_smali_tree

methods = extract_smali_tree("build/decompiled/<apk-hash>")
behaviour = load_catalogue().behaviours["sms_exfiltration"]
report = analyze_methods(methods, behaviour)

print(report.classification)
for flow in report.data_flow.flows:
    print(flow.evidence.to_dict())
```

## Result meanings

- `data_flow_supported`: static may-taint reached a configured sink argument. This is evidence of a possible propagation path, not proof that the path executes at runtime.
- `not_demonstrated`: this analysis did not establish a source-to-sink flow. It is not proof that no such flow exists.
- `inconclusive`: unresolved calls or a non-converged analysis prevent a stronger conclusion.

Every evidence step retains the Smali file, class descriptor, method name, method descriptor, line number, registers, relation, and upstream evidence IDs.

## Current limitations

- Interprocedural summaries are context-insensitive: taint from multiple callsites is joined at a method's parameter and return summary. This can over-approximate a particular callsite.
- Heap analysis does not yet implement full points-to analysis. Static fields and same-register instance receivers are tracked; object aliases and interprocedural object identity can still be missed.
- Collection and array summaries aggregate values for a container rather than preserving precise key/index relationships. This can over-approximate a read.
- Reflection, JNI/native code, Android framework internals, callbacks, asynchronous scheduling, and implicit flows are not resolved.
- Exception regions and switch payloads are parsed, but uncommon Smali assembler constructs may require additional parser coverage.
- Descriptor-specific semantics for overloaded source/sink APIs are a future extension.
- The current engine is static analysis; it does not execute APK code or prove reachability under runtime state.

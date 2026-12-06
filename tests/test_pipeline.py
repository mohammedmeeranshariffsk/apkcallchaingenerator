from apkcallchaingenerator.catalogue.loader import ApiIndicator, Behaviour, IndicatorGroup
from apkcallchaingenerator.pipeline import analyze_methods
from apkcallchaingenerator.smali.parser import Invocation, MethodDefinition, MethodReference, SmaliInstruction


def test_integrated_pipeline_ranks_dataflow_supported_candidate():
    source = MethodReference("Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;")
    sink = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller_ref = MethodReference("Lapp/Entry;", "run", "()V")
    instructions = (
        SmaliInstruction("invoke-interface", ("v0", "v1"), 10),
        SmaliInstruction("move-result-object", ("v2",), 11),
        SmaliInstruction("invoke-virtual", ("v3", "v2"), 12),
        SmaliInstruction("return-void", (), 13),
    )
    caller = MethodDefinition(
        caller_ref, ("public", "static"), "Entry.smali", 1,
        (
            Invocation("invoke-interface", source, ("v0", "v1"), 10),
            Invocation("invoke-virtual", sink, ("v3", "v2"), 12),
        ),
        instructions,
    )
    behaviour = Behaviour(
        "generic_test", "Generic test", "test",
        IndicatorGroup(apis=(ApiIndicator(source.class_descriptor, ("getString",), True),)),
        IndicatorGroup(),
        IndicatorGroup(apis=(ApiIndicator(sink.class_descriptor, ("write",), False, (0,)),)),
        IndicatorGroup(),
    )

    report = analyze_methods((caller,), behaviour)

    assert report.classification == "data_flow_supported"
    assert len(report.data_flow.flows) == 1
    assert report.ranked_candidates[0].dataflow_supported
    assert {snippet.location.line_number for snippet in report.evidence_snippets} >= {10, 11, 12}

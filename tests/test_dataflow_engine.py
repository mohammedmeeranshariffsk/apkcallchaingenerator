from apkcallchaingenerator.catalogue.loader import ApiIndicator, Behaviour, IndicatorGroup
from apkcallchaingenerator.dataflow.engine import analyze_source_to_sink
from apkcallchaingenerator.smali.parser import (
    Invocation, MethodDefinition, MethodReference, SmaliInstruction,
)


def instruction(opcode, *operands, line):
    return SmaliInstruction(opcode, tuple(operands), line)


def method(owner, name, descriptor, flags, instructions, invocations=()):
    return MethodDefinition(
        MethodReference(owner, name, descriptor), tuple(flags),
        owner.strip("L;") + ".smali", 1, tuple(invocations), tuple(instructions),
    )


def behaviour():
    return Behaviour(
        key="test_sensitive_flow",
        title="Sensitive data flow",
        description="Synthetic test behaviour",
        sources=IndicatorGroup(apis=(
            ApiIndicator("Landroid/database/Cursor;", ("getString",), True),
        )),
        transformations=IndicatorGroup(apis=(
            ApiIndicator("Lexample/Codec;", ("encode",), True),
        )),
        sinks=IndicatorGroup(apis=(
            ApiIndicator("Ljava/io/OutputStream;", ("write",), False, (0,)),
        )),
        supporting_indicators=IndicatorGroup(),
    )


def test_source_to_sink_across_static_method_argument_and_return():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    relay = MethodReference(
        "Lexample/Relay;", "passThrough", "(Ljava/lang/String;)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("invoke-static", "v2", line=12),
            instruction("move-result-object", "v3", line=13),
            instruction("invoke-virtual", "v4", "v3", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-static", relay, ("v2",), 12),
            Invocation("invoke-virtual", output_write, ("v4", "v3"), 14),
        ],
    )
    helper = method(
        "Lexample/Relay;", "passThrough", "(Ljava/lang/String;)Ljava/lang/String;",
        ("public", "static"),
        [instruction("return-object", "p0", line=5)],
    )

    result = analyze_source_to_sink((caller, helper), behaviour())

    assert len(result.flows) == 1
    assert result.flows[0].classification == "data_flow_supported"
    assert result.flows[0].evidence.source.location.line_number == 10
    assert result.flows[0].evidence.sink.location.line_number == 14
    assert result.iterations <= 50


def test_source_and_sink_api_presence_without_tainted_sink_argument_is_not_a_flow():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("const/4", "v3", "0x0", line=12),
            instruction("invoke-virtual", "v4", "v3", line=13),
            instruction("return-void", line=14),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", output_write, ("v4", "v3"), 13),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert result.source_count == 1
    assert result.sink_count == 0
    assert result.flows == ()


def test_field_store_and_load_preserve_source_provenance():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("sput-object", "v2", "Lexample/State;->value:Ljava/lang/String;", line=12),
            instruction("sget-object", "v3", "Lexample/State;->value:Ljava/lang/String;", line=13),
            instruction("invoke-virtual", "v4", "v3", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", output_write, ("v4", "v3"), 14),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert len(result.flows) == 1
    relations = {step.relation.value for step in result.flows[0].evidence.steps}
    assert "field_write" in relations
    assert "field_read" in relations


def test_transformations_propagate_taint_only_from_tainted_arguments():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    encode = MethodReference("Lexample/Codec;", "encode", "(Ljava/lang/String;)Ljava/lang/String;")
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("invoke-static", "v2", line=12),
            instruction("move-result-object", "v3", line=13),
            instruction("invoke-virtual", "v4", "v3", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-static", encode, ("v2",), 12),
            Invocation("invoke-virtual", output_write, ("v4", "v3"), 14),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert len(result.flows) == 1
    assert any(step.relation.value == "transformation"
               for step in result.flows[0].evidence.steps)


def test_collection_put_and_get_preserve_taint_within_container():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    map_put = MethodReference("Ljava/util/HashMap;", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;")
    map_get = MethodReference("Ljava/util/HashMap;", "get", "(Ljava/lang/Object;)Ljava/lang/Object;")
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("invoke-virtual", "v3", "v4", "v2", line=12),
            instruction("invoke-virtual", "v3", "v4", line=13),
            instruction("move-result-object", "v5", line=14),
            instruction("invoke-virtual", "v6", "v5", line=15),
            instruction("return-void", line=16),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", map_put, ("v3", "v4", "v2"), 12),
            Invocation("invoke-virtual", map_get, ("v3", "v4"), 13),
            Invocation("invoke-virtual", output_write, ("v6", "v5"), 15),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert len(result.flows) == 1
    relations = {step.relation.value for step in result.flows[0].evidence.steps}
    assert "collection_store" in relations
    assert "collection_load" in relations


def test_sink_evidence_records_conditional_guard():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("if-eqz", "v5", ":skip", line=12),
            instruction("invoke-virtual", "v3", "v2", line=13),
            instruction("label", ":skip", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", output_write, ("v3", "v2"), 13),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert len(result.flows) == 1
    assert any(step.relation.value == "control_flow"
               for step in result.flows[0].evidence.steps)


def test_instance_method_receiver_and_parameter_mapping_preserve_taint():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    relay = MethodReference(
        "Lexample/Relay;", "passThrough", "(Ljava/lang/String;)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("invoke-virtual", "v4", "v2", line=12),
            instruction("move-result-object", "v3", line=13),
            instruction("invoke-virtual", "v5", "v3", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", relay, ("v4", "v2"), 12),
            Invocation("invoke-virtual", output_write, ("v5", "v3"), 14),
        ],
    )
    helper = method(
        "Lexample/Relay;", "passThrough", "(Ljava/lang/String;)Ljava/lang/String;",
        ("public",),
        [instruction("return-object", "p1", line=5)],
    )

    result = analyze_source_to_sink((caller, helper), behaviour())

    assert len(result.flows) == 1
    assert any(step.relation.value == "argument"
               for step in result.flows[0].evidence.steps)
    assert any(step.relation.value == "return"
               for step in result.flows[0].evidence.steps)


def test_wide_arguments_do_not_shift_following_tainted_parameter():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    relay = MethodReference(
        "Lexample/Relay;", "passWideAndString", "(JLjava/lang/String;)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v5", line=11),
            instruction("invoke-static", "v2", "v3", "v5", line=12),
            instruction("move-result-object", "v6", line=13),
            instruction("invoke-virtual", "v7", "v6", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-static", relay, ("v2", "v3", "v5"), 12),
            Invocation("invoke-virtual", output_write, ("v7", "v6"), 14),
        ],
    )
    helper = method(
        "Lexample/Relay;", "passWideAndString", "(JLjava/lang/String;)Ljava/lang/String;",
        ("public", "static"),
        [instruction("return-object", "p2", line=5)],
    )

    result = analyze_source_to_sink((caller, helper), behaviour())

    assert len(result.flows) == 1


def test_tainted_intent_extra_reaches_inter_component_broadcast_sink():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    put_extra = MethodReference(
        "Landroid/content/Intent;", "putExtra",
        "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
    )
    broadcast = MethodReference(
        "Landroid/content/Context;", "sendBroadcast", "(Landroid/content/Intent;)V"
    )
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("invoke-virtual", "v3", "v4", "v2", line=12),
            instruction("move-result-object", "v3", line=13),
            instruction("invoke-virtual", "v5", "v3", line=14),
            instruction("return-void", line=15),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", put_extra, ("v3", "v4", "v2"), 12),
            Invocation("invoke-virtual", broadcast, ("v5", "v3"), 14),
        ],
    )
    behaviour_with_ipc = Behaviour(
        "ipc_exposure", "IPC exposure", "test",
        IndicatorGroup(apis=(ApiIndicator(cursor_get.class_descriptor, ("getString",), True),)),
        IndicatorGroup(apis=(ApiIndicator(
            put_extra.class_descriptor, ("putExtra",), False, (), (), True
        ),)),
        IndicatorGroup(apis=(ApiIndicator(
            broadcast.class_descriptor, ("sendBroadcast",), False, (0,)
        ),)),
        IndicatorGroup(),
    )

    result = analyze_source_to_sink((caller,), behaviour_with_ipc)

    assert len(result.flows) == 1
    assert result.flows[0].evidence.sink.location.line_number == 14


def test_static_field_propagation_reaches_sink_across_methods():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    reader = method(
        "Lexample/Reader;", "send", "()V", ("public", "static"),
        [
            instruction("sget-object", "v1", "Lexample/State;->payload:Ljava/lang/String;", line=20),
            instruction("invoke-virtual", "v2", "v1", line=21),
            instruction("return-void", line=22),
        ],
        [Invocation("invoke-virtual", output_write, ("v2", "v1"), 21)],
    )
    writer = method(
        "Lexample/Writer;", "collect", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v3", line=5),
            instruction("move-result-object", "v4", line=6),
            instruction("sput-object", "v4", "Lexample/State;->payload:Ljava/lang/String;", line=7),
            instruction("return-void", line=8),
        ],
        [Invocation("invoke-interface", cursor_get, ("v0", "v3"), 5)],
    )

    result = analyze_source_to_sink((reader, writer), behaviour())

    assert len(result.flows) == 1
    relations = {step.relation.value for step in result.flows[0].evidence.steps}
    assert "field_write" in relations
    assert "field_read" in relations
    assert result.iterations >= 2


def test_array_store_and_load_preserve_tainted_value():
    cursor_get = MethodReference(
        "Landroid/database/Cursor;", "getString", "(I)Ljava/lang/String;"
    )
    output_write = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    caller = method(
        "Lexample/Entry;", "run", "()V", ("public", "static"),
        [
            instruction("invoke-interface", "v0", "v1", line=10),
            instruction("move-result-object", "v2", line=11),
            instruction("new-array", "v3", "v6", "[Ljava/lang/String;", line=12),
            instruction("aput-object", "v2", "v3", "v4", line=13),
            instruction("aget-object", "v5", "v3", "v4", line=14),
            instruction("invoke-virtual", "v7", "v5", line=15),
            instruction("return-void", line=16),
        ],
        [
            Invocation("invoke-interface", cursor_get, ("v0", "v1"), 10),
            Invocation("invoke-virtual", output_write, ("v7", "v5"), 15),
        ],
    )

    result = analyze_source_to_sink((caller,), behaviour())

    assert len(result.flows) == 1
    relations = {step.relation.value for step in result.flows[0].evidence.steps}
    assert "array_store" in relations
    assert "array_load" in relations

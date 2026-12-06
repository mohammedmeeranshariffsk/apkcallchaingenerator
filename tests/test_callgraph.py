from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.smali import (
    Invocation,
    MethodDefinition,
    MethodReference,
)


def _method(owner: str, name: str, invocations=()) -> MethodDefinition:
    return MethodDefinition(
        method=MethodReference(owner, name, "()V"),
        access_flags=("public",),
        smali_file=f"{owner}.smali",
        start_line=1,
        invocations=tuple(invocations),
    )


def test_builds_edges_between_defined_methods_and_preserves_metadata():
    entry = MethodReference("Lapp/Entry;", "start", "()V")
    helper = MethodReference("Lapp/Sms;", "read", "()V")
    invocation = Invocation(
        opcode="invoke-static",
        target=helper,
        registers=("v0",),
        line_number=12,
    )

    graph = build_call_graph([_method(entry.class_descriptor, entry.name, [invocation]),
                              _method(helper.class_descriptor, helper.name)])

    assert len(graph.nodes) == 2
    assert len(graph.edges) == 1
    edge = graph.edges[0]
    assert edge.caller == entry
    assert edge.target == helper
    assert edge.opcode == "invoke-static"
    assert edge.registers == ("v0",)
    assert edge.smali_file == "Lapp/Entry;.smali"
    assert edge.line_number == 12
    assert graph.internal_edges == (edge,)
    assert graph.external_edges == ()


def test_keeps_external_api_targets_as_external_edges():
    caller = MethodReference("Lapp/Entry;", "start", "()V")
    api = MethodReference("Landroid/telephony/SmsManager;", "sendTextMessage", "()V")
    invocation = Invocation("invoke-virtual", api, ("v1",), 20)

    graph = build_call_graph([_method(caller.class_descriptor, caller.name, [invocation])])

    assert api in graph.nodes
    assert len(graph.external_edges) == 1
    assert graph.external_edges[0].target == api
    assert graph.internal_edges == ()


def test_preserves_distinct_declaring_classes_for_same_method_name():
    caller = MethodReference("Lapp/Entry;", "start", "()V")
    first = MethodReference("Lapp/First;", "send", "()V")
    second = MethodReference("Lapp/Second;", "send", "()V")
    invocations = [
        Invocation("invoke-static", first, (), 5),
        Invocation("invoke-static", second, (), 6),
    ]

    graph = build_call_graph([_method(caller.class_descriptor, caller.name, invocations)])

    assert len(graph.edges) == 2
    assert {edge.target.class_descriptor for edge in graph.edges} == {
        "Lapp/First;",
        "Lapp/Second;",
    }


def test_preserves_multiple_invocations_between_same_methods():
    caller = MethodReference("Lapp/Entry;", "start", "()V")
    target = MethodReference("Lapp/Helper;", "work", "()V")
    invocations = [
        Invocation("invoke-static", target, (), 4),
        Invocation("invoke-static", target, (), 9),
    ]

    graph = build_call_graph([_method(caller.class_descriptor, caller.name, invocations)])

    assert len(graph.edges) == 2
    assert [edge.line_number for edge in graph.edges] == [4, 9]


def test_empty_method_collection_produces_empty_graph():
    graph = build_call_graph([])

    assert graph.nodes == ()
    assert graph.edges == ()
    assert graph.defined_methods == ()

from pathlib import Path

from apkcallchaingenerator.behaviour_analysis import analyze_behaviour
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.catalogue import ApiIndicator, Behaviour, IndicatorGroup
from apkcallchaingenerator.smali import (
    Invocation,
    MethodDefinition,
    MethodReference,
    extract_smali_tree,
)


def _method(owner: str, name: str, invocations=()) -> MethodDefinition:
    return MethodDefinition(
        method=MethodReference(owner, name, "()V"),
        access_flags=("public",),
        smali_file=f"{owner}.smali",
        start_line=1,
        invocations=tuple(invocations),
    )


def _callback_methods(
    root: Path,
    thread_setup: tuple[str, ...] | None = None,
) -> tuple[MethodDefinition, ...]:
    smali_root = root / "smali" / "app"
    smali_root.mkdir(parents=True)
    if thread_setup is None:
        thread_setup = (
            "new-instance v0, Ljava/lang/Thread;",
            "new-instance v1, Lapp/Worker;",
            "invoke-direct {v0, v1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V",
            "invoke-virtual {v0}, Ljava/lang/Thread;->start()V",
        )
    entry_smali = """.class public Lapp/Entry;
.super Ljava/lang/Object;

.method public onReceive()V
    .locals 5
    invoke-static {}, Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;
__THREAD_SETUP__
    return-void
.end method

.method private static synthetic access$700()V
    invoke-static {}, Lapp/Entry;->send()V
    return-void
.end method

.method private static send()V
    invoke-virtual {v0, v1}, Ljava/io/OutputStream;->write([B)V
    return-void
.end method
""".replace(
        "__THREAD_SETUP__",
        "\n".join(f"    {instruction}" for instruction in thread_setup),
    )
    (smali_root / "Entry.smali").write_text(entry_smali, encoding="utf-8")
    (smali_root / "Worker.smali").write_text(
        """.class public Lapp/Worker;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;

.method public run()V
    invoke-static {}, Lapp/Entry;->access$700()V
    return-void
.end method
""",
        encoding="utf-8",
    )
    (smali_root / "UnrelatedWorker.smali").write_text(
        """.class public Lapp/UnrelatedWorker;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;

.method public run()V
    return-void
.end method
""",
        encoding="utf-8",
    )
    return extract_smali_tree(root)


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
    assert edge.edge_kind == "direct"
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


def test_thread_start_resolves_only_its_runnable_and_keeps_synthetic_calls(tmp_path):
    methods = _callback_methods(tmp_path)
    graph = build_call_graph(methods)
    entry = MethodReference("Lapp/Entry;", "onReceive", "()V")
    runnable = MethodReference("Lapp/Worker;", "run", "()V")
    unrelated = MethodReference("Lapp/UnrelatedWorker;", "run", "()V")
    synthetic = MethodReference("Lapp/Entry;", "access$700", "()V")
    private_method = MethodReference("Lapp/Entry;", "send", "()V")

    callback_edges = [edge for edge in graph.edges if edge.edge_kind == "callback"]
    assert len(callback_edges) == 1
    assert (callback_edges[0].caller, callback_edges[0].target) == (entry, runnable)
    assert all(
        not (edge.caller == entry and edge.target == unrelated)
        for edge in graph.edges
    )

    worker = next(item for item in methods if item.method == runnable)
    assert worker.implemented_interfaces == ("Ljava/lang/Runnable;",)
    assert any(item.method == synthetic for item in methods)
    assert any(
        edge.caller == runnable and edge.target == synthetic and edge.edge_kind == "direct"
        for edge in graph.edges
    )
    assert any(
        edge.caller == synthetic and edge.target == private_method and edge.edge_kind == "direct"
        for edge in graph.edges
    )


def test_source_to_sink_path_can_traverse_inferred_runnable_callback(tmp_path):
    graph = build_call_graph(_callback_methods(tmp_path))
    source_api = MethodReference(
        "Landroid/telephony/SmsMessage;",
        "getMessageBody",
        "()Ljava/lang/String;",
    )
    sink_api = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    behaviour = Behaviour(
        key="callback_path",
        title="Callback path",
        description="",
        sources=IndicatorGroup(
            apis=(ApiIndicator(source_api.class_descriptor, (source_api.name,)),)
        ),
        transformations=IndicatorGroup(),
        sinks=IndicatorGroup(
            apis=(ApiIndicator(sink_api.class_descriptor, (sink_api.name,)),)
        ),
        supporting_indicators=IndicatorGroup(),
    )

    result = analyze_behaviour(graph, behaviour)

    assert len(result.candidate_paths) == 1
    path = result.candidate_paths[0]
    assert [method.name for method in path.methods] == [
        "onReceive",
        "run",
        "access$700",
        "send",
    ]
    assert [edge.edge_kind for edge in path.call_edges] == [
        "callback",
        "direct",
        "direct",
    ]


def test_resolves_runnable_reference_moved_to_another_register(tmp_path):
    methods = _callback_methods(
        tmp_path,
        (
            "new-instance v0, Lapp/Worker;",
            "move-object v1, v0",
            "new-instance v2, Ljava/lang/Thread;",
            "invoke-direct {v2, v1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V",
            "invoke-virtual {v2}, Ljava/lang/Thread;->start()V",
        ),
    )

    graph = build_call_graph(methods)
    callback_edges = [edge for edge in graph.edges if edge.edge_kind == "callback"]

    assert [edge.target for edge in callback_edges] == [
        MethodReference("Lapp/Worker;", "run", "()V")
    ]


def test_resolves_runnable_argument_in_invoke_range_constructor(tmp_path):
    methods = _callback_methods(
        tmp_path,
        (
            "new-instance v0, Ljava/lang/Thread;",
            "new-instance v1, Lapp/Worker;",
            "invoke-direct/range {v0 .. v1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V",
            "invoke-virtual {v0}, Ljava/lang/Thread;->start()V",
        ),
    )

    graph = build_call_graph(methods)
    callback_edges = [edge for edge in graph.edges if edge.edge_kind == "callback"]

    assert [edge.target for edge in callback_edges] == [
        MethodReference("Lapp/Worker;", "run", "()V")
    ]


def test_does_not_use_runnable_association_after_register_overwrite(tmp_path):
    methods = _callback_methods(
        tmp_path,
        (
            "new-instance v0, Lapp/Worker;",
            "const/4 v0, 0x0",
            "new-instance v1, Ljava/lang/Thread;",
            "invoke-direct {v1, v0}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V",
            "invoke-virtual {v1}, Ljava/lang/Thread;->start()V",
        ),
    )

    graph = build_call_graph(methods)

    assert not [edge for edge in graph.edges if edge.edge_kind == "callback"]


def test_resolves_callback_after_thread_reference_moves_register(tmp_path):
    methods = _callback_methods(
        tmp_path,
        (
            "new-instance v0, Ljava/lang/Thread;",
            "new-instance v1, Lapp/Worker;",
            "invoke-direct {v0, v1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V",
            "move-object v2, v0",
            "invoke-virtual {v2}, Ljava/lang/Thread;->start()V",
        ),
    )

    graph = build_call_graph(methods)
    callback_edges = [edge for edge in graph.edges if edge.edge_kind == "callback"]

    assert [edge.target for edge in callback_edges] == [
        MethodReference("Lapp/Worker;", "run", "()V")
    ]

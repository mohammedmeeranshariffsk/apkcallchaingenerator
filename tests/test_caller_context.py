from apkcallchaingenerator.caller_context import build_caller_context_report
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.catalogue import ApiIndicator, Behaviour, IndicatorGroup
from apkcallchaingenerator.smali import Invocation, MethodDefinition, MethodReference


def _method(owner, name, invocations=()):
    return MethodDefinition(
        method=MethodReference(owner, name, "()V"),
        access_flags=("public",),
        smali_file=f"{owner}.smali",
        start_line=1,
        invocations=tuple(invocations),
    )


def _behaviour(sources=(), transforms=(), sinks=(), supporting=()):
    return Behaviour(
        key="test_behaviour",
        title="Test behaviour",
        description="Test",
        sources=IndicatorGroup(apis=tuple(sources)),
        transformations=IndicatorGroup(apis=tuple(transforms)),
        sinks=IndicatorGroup(apis=tuple(sinks)),
        supporting_indicators=IndicatorGroup(apis=tuple(supporting)),
    )


def test_discovers_every_api_category_without_source_sink_gate():
    transform = MethodReference("Landroid/util/Base64;", "encodeToString", "()V")
    support = MethodReference("Ljava/net/URL;", "openConnection", "()V")
    graph = build_call_graph([
        _method("Lapp/Worker;", "run", [
            Invocation("invoke-static", transform, (), 10),
            Invocation("invoke-virtual", support, (), 11),
        ])
    ])
    behaviour = _behaviour(
        transforms=[ApiIndicator(transform.class_descriptor, (transform.name,))],
        supporting=[ApiIndicator(support.class_descriptor, (support.name,))],
    )

    report = build_caller_context_report(graph, behaviour)

    assert report["indicator_counts_by_role"]["transformation"] == 1
    assert report["indicator_counts_by_role"]["supporting"] == 1
    assert report["merged_component_count"] == 1
    assert report["components"][0]["relationship"] == "shared_context_only"


def test_five_level_caller_expansion_preserves_full_chain():
    api = MethodReference("Landroid/telephony/SmsMessage;", "getMessageBody", "()V")
    methods = [
        _method("Lapp/C0;", "m0", [Invocation("invoke-virtual", api, (), 20)])
    ]
    for index in range(1, 6):
        caller = MethodReference(f"Lapp/C{index};", f"m{index}", "()V")
        callee = MethodReference(f"Lapp/C{index - 1};", f"m{index - 1}", "()V")
        methods.append(_method(caller.class_descriptor, caller.name, [
            Invocation("invoke-static", callee, (), index)
        ]))
    graph = build_call_graph(methods)
    behaviour = _behaviour(
        sources=[ApiIndicator(api.class_descriptor, (api.name,))]
    )

    report = build_caller_context_report(graph, behaviour, caller_depth=5)

    component = report["components"][0]
    depths = {item["method"]: item["minimum_caller_depth"] for item in component["methods"]}
    assert max(depths.values()) == 5
    assert len(component["edges"]) == 5


def test_common_ancestor_is_not_reported_as_sequential_chain():
    source = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    graph = build_call_graph([
        _method("Lapp/Root;", "start", [
            Invocation("invoke-static", MethodReference("Lapp/Reader;", "read", "()V"), (), 1),
            Invocation("invoke-static", MethodReference("Lapp/Uploader;", "upload", "()V"), (), 2),
        ]),
        _method("Lapp/Reader;", "read", [Invocation("invoke-virtual", source, (), 3)]),
        _method("Lapp/Uploader;", "upload", [Invocation("invoke-virtual", sink, (), 4)]),
    ])
    behaviour = _behaviour(
        sources=[ApiIndicator(source.class_descriptor, (source.name,))],
        sinks=[ApiIndicator(sink.class_descriptor, (sink.name,))],
    )

    report = build_caller_context_report(graph, behaviour)

    assert report["merged_component_count"] == 1
    assert report["components"][0]["relationship"] == "shared_context_only"
    assert report["components"][0]["directed_indicator_paths"] == []
    assert len(report["components"][0]["shared_methods"]) == 1


def test_directed_indicator_method_path_is_retained():
    source = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    graph = build_call_graph([
        _method("Lapp/Entry;", "start", [
            Invocation("invoke-virtual", source, (), 1),
            Invocation("invoke-static", MethodReference("Lapp/Upload;", "send", "()V"), (), 2),
        ]),
        _method("Lapp/Upload;", "send", [Invocation("invoke-virtual", sink, (), 3)]),
    ])
    behaviour = _behaviour(
        sources=[ApiIndicator(source.class_descriptor, (source.name,))],
        sinks=[ApiIndicator(sink.class_descriptor, (sink.name,))],
    )

    report = build_caller_context_report(graph, behaviour)

    assert report["components"][0]["relationship"] == "connected_indicator_methods"
    assert report["components"][0]["directed_indicator_paths"]


def test_cycles_do_not_expand_forever_and_disconnected_indicators_stay_separate():
    api_a = MethodReference("Landroid/A;", "a", "()V")
    api_b = MethodReference("Landroid/B;", "b", "()V")
    graph = build_call_graph([
        _method("Lapp/A;", "one", [
            Invocation("invoke-static", MethodReference("Lapp/B;", "two", "()V"), (), 1),
            Invocation("invoke-virtual", api_a, (), 2),
        ]),
        _method("Lapp/B;", "two", [
            Invocation("invoke-static", MethodReference("Lapp/A;", "one", "()V"), (), 3),
            Invocation("invoke-virtual", api_b, (), 4),
        ]),
    ])
    behaviour = _behaviour(
        sources=[ApiIndicator(api_a.class_descriptor, (api_a.name,))],
        sinks=[ApiIndicator(api_b.class_descriptor, (api_b.name,))],
    )

    report = build_caller_context_report(graph, behaviour)

    assert report["caller_context_count"] == 2
    assert report["merged_component_count"] == 1
    assert len(report["components"][0]["methods"]) == 2



def test_generates_potential_chain_from_supporting_indicator_without_source_or_sink():
    support = MethodReference("Ljava/net/URL;", "openConnection", "()V")
    graph = build_call_graph([
        _method("Lapp/Worker;", "run", [
            Invocation("invoke-virtual", support, (), 11),
        ])
    ])
    behaviour = _behaviour(
        supporting=[ApiIndicator(support.class_descriptor, (support.name,))]
    )

    report = build_caller_context_report(graph, behaviour)

    assert report["indicator_counts_by_role"]["supporting"] == 1
    assert len(report["potential_call_chains"]) == 1
    chain = report["potential_call_chains"][0]
    assert chain["indicator_role"] == "supporting"
    assert chain["indicator_api"].endswith("->openConnection()V")
    assert chain["methods"] == ["Lapp/Worker;->run()V"]
    assert "connections" not in chain
    assert chain["api_callsite"]["line"] == 11


def test_potential_chains_keep_branch_paths_separate():
    source = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    graph = build_call_graph([
        _method("Lapp/Root;", "start", [
            Invocation("invoke-static", MethodReference("Lapp/Reader;", "read", "()V"), (), 1),
            Invocation("invoke-static", MethodReference("Lapp/Uploader;", "upload", "()V"), (), 2),
        ]),
        _method("Lapp/Reader;", "read", [Invocation("invoke-virtual", source, (), 3)]),
        _method("Lapp/Uploader;", "upload", [Invocation("invoke-virtual", sink, (), 4)]),
    ])
    behaviour = _behaviour(
        sources=[ApiIndicator(source.class_descriptor, (source.name,))],
        sinks=[ApiIndicator(sink.class_descriptor, (sink.name,))],
    )

    report = build_caller_context_report(graph, behaviour)

    chains = report["potential_call_chains"]
    assert len(chains) == 2
    method_routes = [chain["methods"] for chain in chains]
    assert ["Lapp/Root;->start()V", "Lapp/Reader;->read()V"] in method_routes
    assert ["Lapp/Root;->start()V", "Lapp/Uploader;->upload()V"] in method_routes

def test_rejects_negative_caller_depth():
    try:
        build_caller_context_report(build_call_graph([]), _behaviour(), caller_depth=-1)
    except ValueError as exc:
        assert "caller_depth" in str(exc)
    else:
        raise AssertionError("Expected negative caller depth to fail")


def test_potential_chain_selection_interleaves_roles_before_api_diversity():
    apis = [
        MethodReference("Landroid/A;", "sourceOne", "()V"),
        MethodReference("Landroid/A;", "sourceTwo", "()V"),
        MethodReference("Landroid/B;", "transform", "()V"),
        MethodReference("Landroid/C;", "sink", "()V"),
        MethodReference("Landroid/D;", "support", "()V"),
    ]
    graph = build_call_graph([
        _method(f"Lapp/Worker{index};", "run", [
            Invocation("invoke-static", api, (), index + 1)
        ])
        for index, api in enumerate(apis)
    ])
    behaviour = _behaviour(
        sources=[
            ApiIndicator(apis[0].class_descriptor, (apis[0].name,)),
            ApiIndicator(apis[1].class_descriptor, (apis[1].name,)),
        ],
        transforms=[ApiIndicator(apis[2].class_descriptor, (apis[2].name,))],
        sinks=[ApiIndicator(apis[3].class_descriptor, (apis[3].name,))],
        supporting=[ApiIndicator(apis[4].class_descriptor, (apis[4].name,))],
    )

    report = build_caller_context_report(graph, behaviour)
    chains = report["potential_call_chains"]

    assert [item["indicator_role"] for item in chains[:4]] == [
        "source", "transformation", "sink", "supporting"
    ]
    assert len(chains) == 5
    assert len(chains[0]["indicator_callsites"]) == 1


def test_duplicate_method_routes_keep_distinct_indicator_callsites():
    api_a = MethodReference("Landroid/A;", "first", "()V")
    api_b = MethodReference("Landroid/B;", "second", "()V")
    graph = build_call_graph([
        _method("Lapp/Worker;", "run", [
            Invocation("invoke-static", api_a, (), 1),
            Invocation("invoke-static", api_b, (), 2),
        ])
    ])
    behaviour = _behaviour(
        sources=[ApiIndicator(api_a.class_descriptor, (api_a.name,))],
        sinks=[ApiIndicator(api_b.class_descriptor, (api_b.name,))],
    )

    report = build_caller_context_report(graph, behaviour)
    chains = report["potential_call_chains"]

    assert len(chains) == 1
    assert chains[0]["methods"] == ["Lapp/Worker;->run()V"]
    assert {item["role"] for item in chains[0]["indicator_callsites"]} == {
        "source", "sink"
    }
    assert {item["line"] for item in chains[0]["indicator_callsites"]} == {1, 2}

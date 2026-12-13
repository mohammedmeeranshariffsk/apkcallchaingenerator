from apkcallchaingenerator.behaviour_analysis import (
    analyze_behaviour,
    find_api_matches,
    find_candidate_call_paths,
)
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


def _behaviour(sources, sinks, transformations=(), supporting=()):
    return Behaviour(
        key="sms_exfiltration",
        title="SMS exfiltration",
        description="Test behaviour",
        sources=IndicatorGroup(apis=tuple(sources)),
        transformations=IndicatorGroup(apis=tuple(transformations)),
        sinks=IndicatorGroup(apis=tuple(sinks)),
        supporting_indicators=IndicatorGroup(apis=tuple(supporting)),
    )


def test_matches_catalogue_api_by_exact_declaring_class_and_method():
    caller = MethodReference("Lapp/Reader;", "read", "()V")
    source_api = MethodReference(
        "Landroid/content/ContentResolver;", "query", "()V"
    )
    wrong_owner = MethodReference("Lapp/Other;", "query", "()V")
    methods = [
        _method(
            caller.class_descriptor,
            caller.name,
            [
                Invocation("invoke-virtual", source_api, ("v0",), 10),
                Invocation("invoke-virtual", wrong_owner, ("v0",), 11),
            ],
        )
    ]
    graph = build_call_graph(methods)
    group = IndicatorGroup(
        apis=(ApiIndicator("Landroid/content/ContentResolver;", ("query",)),)
    )

    matches = find_api_matches(graph, group, "source")

    assert len(matches) == 1
    assert matches[0].caller == caller
    assert matches[0].invocation.target == source_api
    assert matches[0].role == "source"


def test_finds_candidate_path_between_source_and_sink_callers():
    entry = MethodReference("Lapp/Entry;", "start", "()V")
    helper = MethodReference("Lapp/Helper;", "send", "()V")
    source_api = MethodReference(
        "Landroid/content/ContentResolver;", "query", "()V"
    )
    sink_api = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    methods = [
        _method(
            entry.class_descriptor,
            entry.name,
            [
                Invocation("invoke-virtual", source_api, ("v0",), 5),
                Invocation("invoke-static", helper, (), 6),
            ],
        ),
        _method(
            helper.class_descriptor,
            helper.name,
            [Invocation("invoke-virtual", sink_api, ("v1",), 20)],
        ),
    ]
    graph = build_call_graph(methods)
    behaviour = _behaviour(
        [ApiIndicator(source_api.class_descriptor, ("query",))],
        [ApiIndicator(sink_api.class_descriptor, ("write",))],
    )

    result = analyze_behaviour(graph, behaviour)

    assert len(result.sources) == 1
    assert len(result.sinks) == 1
    assert len(result.candidate_paths) == 1
    path = result.candidate_paths[0]
    assert path.methods == (entry, helper)
    assert len(path.call_edges) == 1
    assert path.call_edges[0].caller == entry
    assert path.call_edges[0].target == helper
    assert path.source.invocation.target == source_api
    assert path.sink.invocation.target == sink_api


def test_same_method_source_and_sink_is_reported_as_zero_hop_candidate():
    caller = MethodReference("Lapp/Combined;", "run", "()V")
    source_api = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink_api = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    graph = build_call_graph(
        [
            _method(
                caller.class_descriptor,
                caller.name,
                [
                    Invocation("invoke-virtual", source_api, (), 4),
                    Invocation("invoke-virtual", sink_api, (), 8),
                ],
            )
        ]
    )

    paths = find_candidate_call_paths(
        graph,
        find_api_matches(
            graph,
            IndicatorGroup(
                apis=(ApiIndicator(source_api.class_descriptor, ("query",)),)
            ),
            "source",
        ),
        find_api_matches(
            graph,
            IndicatorGroup(
                apis=(ApiIndicator(sink_api.class_descriptor, ("write",)),)
            ),
            "sink",
        ),
    )

    assert len(paths) == 1
    assert paths[0].methods == (caller,)
    assert paths[0].call_edges == ()


def test_does_not_create_path_when_source_and_sink_are_disconnected():
    source_caller = MethodReference("Lapp/Reader;", "read", "()V")
    sink_caller = MethodReference("Lapp/Uploader;", "upload", "()V")
    source_api = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink_api = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    graph = build_call_graph(
        [
            _method(
                source_caller.class_descriptor,
                source_caller.name,
                [Invocation("invoke-virtual", source_api, (), 4)],
            ),
            _method(
                sink_caller.class_descriptor,
                sink_caller.name,
                [Invocation("invoke-virtual", sink_api, (), 8)],
            ),
        ]
    )
    behaviour = _behaviour(
        [ApiIndicator(source_api.class_descriptor, ("query",))],
        [ApiIndicator(sink_api.class_descriptor, ("write",))],
    )

    result = analyze_behaviour(graph, behaviour)

    assert result.sources
    assert result.sinks
    assert result.candidate_paths == ()


def test_skips_secondary_matching_when_primary_source_and_sink_are_absent():
    caller = MethodReference("Lapp/Worker;", "process", "()V")
    api_refs = [
        MethodReference("Landroid/util/Base64;", "encodeToString", "()V"),
        MethodReference("Ljava/net/URL;", "openConnection", "()V"),
    ]
    graph = build_call_graph(
        [
            _method(
                caller.class_descriptor,
                caller.name,
                [
                    Invocation("invoke-static", api_refs[0], (), 3),
                    Invocation("invoke-virtual", api_refs[1], (), 4),
                ],
            )
        ]
    )
    behaviour = _behaviour(
        [],
        [],
        transformations=[ApiIndicator("Landroid/util/Base64;", ("encodeToString",))],
        supporting=[ApiIndicator("Ljava/net/URL;", ("openConnection",))],
    )

    result = analyze_behaviour(graph, behaviour)

    assert result.sources == ()
    assert result.sinks == ()
    assert result.transformations == ()
    assert result.supporting_indicators == ()
    assert result.candidate_paths == ()


def test_rejects_invalid_path_limits():
    try:
        find_candidate_call_paths(build_call_graph([]), [], [], max_paths=0)
    except ValueError as exc:
        assert "max_paths" in str(exc)
    else:
        raise AssertionError("Expected invalid max_paths to fail")


def test_matches_secondary_indicators_only_after_primary_gate_passes():
    caller = MethodReference("Lapp/Worker;", "process", "()V")
    source_api = MethodReference("Landroid/content/ContentResolver;", "query", "()V")
    sink_api = MethodReference("Ljava/io/OutputStream;", "write", "()V")
    transform_api = MethodReference("Landroid/util/Base64;", "encodeToString", "()V")
    support_api = MethodReference("Ljava/net/URL;", "openConnection", "()V")
    graph = build_call_graph([
        _method(caller.class_descriptor, caller.name, [
            Invocation("invoke-virtual", source_api, (), 1),
            Invocation("invoke-virtual", sink_api, (), 2),
            Invocation("invoke-static", transform_api, (), 3),
            Invocation("invoke-virtual", support_api, (), 4),
        ])
    ])
    behaviour = _behaviour(
        [ApiIndicator(source_api.class_descriptor, ("query",))],
        [ApiIndicator(sink_api.class_descriptor, ("write",))],
        transformations=[ApiIndicator(transform_api.class_descriptor, ("encodeToString",))],
        supporting=[ApiIndicator(support_api.class_descriptor, ("openConnection",))],
    )

    result = analyze_behaviour(graph, behaviour)

    assert len(result.sources) == 1
    assert len(result.sinks) == 1
    assert len(result.transformations) == 1
    assert len(result.supporting_indicators) == 1

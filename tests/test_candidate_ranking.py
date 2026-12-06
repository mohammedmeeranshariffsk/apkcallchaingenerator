from apkcallchaingenerator.behaviour_analysis import ApiIndicatorMatch, CandidateCallPath
from apkcallchaingenerator.callgraph import CallEdge
from apkcallchaingenerator.candidate_ranking import group_and_rank_candidate_paths
from apkcallchaingenerator.catalogue import ApiIndicator
from apkcallchaingenerator.smali import MethodReference


def _match(role, caller, target, line):
    indicator = ApiIndicator(target.class_descriptor, (target.name,))
    edge = CallEdge(caller, target, "invoke-virtual", (), "sample.smali", line)
    return ApiIndicatorMatch(role, indicator, caller, edge)


def _path(methods, source_line, sink_line):
    source_caller, sink_caller = methods[0], methods[-1]
    source_target = MethodReference("Landroid/database/Cursor;", "getString", "()Ljava/lang/String;")
    sink_target = MethodReference("Ljava/io/OutputStream;", "write", "([B)V")
    return CandidateCallPath(
        source=_match("source", source_caller, source_target, source_line),
        sink=_match("sink", sink_caller, sink_target, sink_line),
        methods=methods,
        call_edges=(),
    )


def test_groups_duplicate_routes_but_preserves_distinct_callsites():
    reader = MethodReference("Lapp/Reader;", "read", "()V")
    sender = MethodReference("Lapp/Sender;", "send", "()V")
    route = (reader, sender)
    paths = (_path(route, 10, 40), _path(route, 20, 40))

    groups = group_and_rank_candidate_paths(paths)

    assert len(groups) == 1
    assert len(groups[0].paths) == 2
    assert [path.source.invocation.line_number for path in groups[0].paths] == [10, 20]


def test_ranks_routes_using_transformations_and_supporting_indicators():
    reader = MethodReference("Lapp/Reader;", "read", "()V")
    sender = MethodReference("Lapp/Sender;", "send", "()V")
    other_reader = MethodReference("Lapp/OtherReader;", "read", "()V")
    other_middle = MethodReference("Lapp/OtherMiddle;", "process", "()V")
    other_sender = MethodReference("Lapp/OtherSender;", "send", "()V")
    strong_route = (reader, sender)
    weaker_route = (other_reader, other_middle, other_sender)

    transform_target = MethodReference("Ljavax/crypto/Cipher;", "doFinal", "([B)[B")
    support_target = MethodReference("Ljava/net/URLConnection;", "setDoOutput", "(Z)V")
    transform = _match("transformation", sender, transform_target, 30)
    support = _match("supporting", reader, support_target, 15)
    unrelated = _match("transformation", MethodReference("Lapp/Unrelated;", "run", "()V"),
                       transform_target, 99)

    groups = group_and_rank_candidate_paths(
        (_path(weaker_route, 5, 80), _path(strong_route, 10, 40)),
        transformations=(transform, unrelated),
        supporting_indicators=(support,),
    )

    assert groups[0].methods == strong_route
    assert groups[0].rank == 1
    assert groups[0].score == 73
    assert len(groups[0].transformation_matches) == 1
    assert len(groups[0].supporting_matches) == 1
    assert groups[1].methods == weaker_route
    assert groups[1].rank == 2


def test_empty_input_returns_no_groups():
    assert group_and_rank_candidate_paths(()) == ()


def test_dataflow_evidence_ranks_supported_route_above_indicator_only_route():
    from apkcallchaingenerator.dataflow.evidence import (
        DataFlowEvidence, EvidenceLocation, EvidenceStep, FlowRelation,
    )

    reader = MethodReference("Lapp/Reader;", "read", "()V")
    sender = MethodReference("Lapp/Sender;", "send", "()V")
    route = _path((reader, sender), 10, 40)
    source_step = EvidenceStep(
        "source", FlowRelation.SOURCE,
        EvidenceLocation("sample.smali", reader.class_descriptor, reader.name,
                         reader.descriptor, 10),
        "source",
    )
    sink_step = EvidenceStep(
        "sink", FlowRelation.SINK,
        EvidenceLocation("sample.smali", sender.class_descriptor, sender.name,
                         sender.descriptor, 40),
        "sink",
    )
    evidence = DataFlowEvidence("test", source_step, sink_step, (source_step, sink_step))

    groups = group_and_rank_candidate_paths((route,), data_flow_evidence=(evidence,))

    assert groups[0].dataflow_supported
    assert groups[0].evidence == (evidence,)
    assert dict(groups[0].score_breakdown)["data_flow_supported_evidence"] == 60

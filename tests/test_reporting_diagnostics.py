from apkcallchaingenerator.reporting import build_analysis_report


def test_report_preserves_discovery_diagnostics_when_provided():
    discovery = {
        "status": "no_connected_paths",
        "reason": "Source and sink callsites were found but no path connected them.",
        "counts": {"source_callsites": 2, "sink_callsites": 3, "connected_paths": 0},
        "matched_callsites": {"sources": [{"api": "Landroid/telephony/SmsMessage;->getMessageBody()"}]},
        "analysis_scope": "Method-level call-graph reachability only.",
    }

    report = build_analysis_report(
        behaviour_title="SMS exfiltration",
        candidates=[],
        discovery=discovery,
    )

    assert report["candidates"] == []
    assert report["discovery"] == discovery
    assert report["discovery"]["counts"]["connected_paths"] == 0


def test_report_keeps_legacy_shape_when_discovery_is_omitted():
    report = build_analysis_report(
        behaviour_title="SMS exfiltration",
        candidates=[],
    )

    assert report == {
        "behaviour_title": "SMS exfiltration",
        "candidates": [],
    }


def test_report_preserves_edge_classification_for_candidate_routes():
    call_edges = [
        {
            "kind": "callback",
            "caller": "Lapp/Entry;->start()V",
            "callee": "Lapp/Worker;->run()V",
            "file": "smali/app/Entry.smali",
            "line": 12,
        },
        {
            "kind": "direct",
            "caller": "Lapp/Worker;->run()V",
            "callee": "Lapp/Entry;->send()V",
            "file": "smali/app/Worker.smali",
            "line": 8,
        },
    ]

    report = build_analysis_report(
        behaviour_title="SMS exfiltration",
        candidates=[
            {
                "call_chain": ["Lapp/Entry;->start()V"],
                "call_edges": call_edges,
                "summary": "Static candidate",
                "assessment": "inconclusive",
            }
        ],
    )

    assert report["candidates"][0]["call_edges"] == call_edges

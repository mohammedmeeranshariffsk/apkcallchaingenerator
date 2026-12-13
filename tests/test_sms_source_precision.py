from apkcallchaingenerator.behaviour_analysis import find_api_matches
from apkcallchaingenerator.callgraph import build_call_graph
from apkcallchaingenerator.catalogue import load_catalogue
from apkcallchaingenerator.smali import Invocation, MethodDefinition, MethodReference


def _method(owner, name, invocations):
    return MethodDefinition(
        method=MethodReference(owner, name, "()V"),
        access_flags=("public",),
        smali_file="smali/app/Reader.smali",
        start_line=1,
        invocations=tuple(invocations),
    )


def test_sms_sources_exclude_generic_cursor_and_provider_apis():
    behaviour = load_catalogue().behaviours["sms_exfiltration"]
    cursor_owner = "Landroid/database/Cursor;"
    resolver_owner = "Landroid/content/ContentResolver;"
    sms_owner = "Landroid/telephony/SmsMessage;"
    assert all(api.class_descriptor != cursor_owner for api in behaviour.sources.apis)
    assert all(
        not (api.class_descriptor == resolver_owner and "query" in api.methods)
        for api in behaviour.sources.apis
    )
    assert any(
        api.class_descriptor == sms_owner and "createFromPdu" in api.methods
        for api in behaviour.sources.apis
    )

    caller = "Lapp/Reader;"
    invocations = [
        Invocation("invoke-interface", MethodReference(cursor_owner, "getString", "(I)Ljava/lang/String;"), ("v0", "v1"), 10),
        Invocation("invoke-virtual", MethodReference(resolver_owner, "query", "()V"), ("v0",), 11),
        Invocation("invoke-static", MethodReference(sms_owner, "createFromPdu", "([B)Landroid/telephony/SmsMessage;"), ("v0",), 12),
    ]
    graph = build_call_graph([_method(caller, "read", invocations)])

    matches = find_api_matches(graph, behaviour.sources, "source")

    assert len(matches) == 1
    assert matches[0].invocation.target.class_descriptor == sms_owner
    assert matches[0].invocation.target.name == "createFromPdu"


def test_generic_provider_query_is_retained_only_as_supporting_context():
    behaviour = load_catalogue().behaviours["sms_exfiltration"]
    assert any(
        api.class_descriptor == "Landroid/content/ContentResolver;"
        and "query" in api.methods
        for api in behaviour.supporting_indicators.apis
    )

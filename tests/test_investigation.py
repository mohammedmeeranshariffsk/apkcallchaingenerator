from apkcallchaingenerator.investigation import (
    AgenticInvestigator,
    StaticInvestigationTools,
    investigation_report_to_dict,
)
from apkcallchaingenerator.smali import extract_smali_tree


def _fixture(tmp_path):
    root = tmp_path / "decoded"
    source = root / "smali" / "app" / "Loader.smali"
    source.parent.mkdir(parents=True)
    source.write_text(
        ".class public Lapp/Loader;\n"
        ".super Ljava/lang/Object;\n"
        ".method public load(Ljava/lang/String;)V\n"
        "    .locals 2\n"
        "    invoke-virtual {v0, v1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    methods = extract_smali_tree(root)
    return root, methods


def test_static_tools_find_api_and_return_method_body(tmp_path):
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)

    found = tools.run("search_api_calls", {"query": "DexClassLoader"})
    method = tools.run("get_method", {
        "method": "Lapp/Loader;->load(Ljava/lang/String;)V"
    })

    assert found["total"] == 1
    assert found["matches"][0]["caller"] == "Lapp/Loader;->load(Ljava/lang/String;)V"
    assert method["found"] is True
    assert "DexClassLoader" in method["code"]


def test_investigator_uses_tools_and_validates_evidence_ids(tmp_path):
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)

    class FakeClient:
        model = "fake-local-model"

        def __init__(self):
            self.responses = iter([
                '{"action":"tool","tool":"search_api_calls","arguments":{"query":"DexClassLoader"},"reason":"Locate loader API"}',
                '{"action":"tool","tool":"get_method","arguments":{"method":"Lapp/Loader;->load(Ljava/lang/String;)V"},"reason":"Inspect loader call"}',
                '{"action":"final","assessment":"supported","summary":"A loader constructor call is present.","reasoning":"The method invokes DexClassLoader constructor; successful loading is not proven.","evidence_references":["E001","E002"],"missing_evidence":["Successful constructor completion"],"limitations":["Static evidence only"]}',
            ])

        def complete(self, messages):
            return next(self.responses)

    report = AgenticInvestigator(
        FakeClient(), tools, max_rounds=4, max_tool_calls=4
    ).investigate("dynamic_code_loading", "Application may construct DexClassLoader")

    assert report.assessment == "supported"
    assert report.evidence_references == ("E001", "E002")
    assert report.rounds == 3
    assert investigation_report_to_dict(report)["model"] == "fake-local-model"


def test_investigator_rejects_unknown_evidence_reference(tmp_path):
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)

    class FakeClient:
        model = "fake"

        def complete(self, messages):
            return (
                '{"action":"final","assessment":"supported",'
                '"summary":"Claim","reasoning":"Reason",'
                '"evidence_references":["E999"],'
                '"missing_evidence":[],"limitations":[]}'
            )

    import pytest
    with pytest.raises(ValueError, match="unknown evidence"):
        AgenticInvestigator(FakeClient(), tools).investigate(
            "dynamic_code_loading", "Potential dynamic loader"
        )


def test_search_methods_accepts_model_argument_alias_and_traces_every_exchange(tmp_path, capsys):
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)

    class FakeClient:
        model = "fake-local-model"

        def __init__(self):
            self.responses = iter([
                '{"action":"tool","tool":"search_methods","arguments":{"search_string":"DexClassLoader","max_results":5},"reason":"Find dynamic loader references"}',
                '{"action":"final","assessment":"supported","summary":"DexClassLoader is referenced in a method body.","reasoning":"The returned Smali method contains the constructor invocation.","evidence_references":["E001"],"missing_evidence":[],"limitations":[]}',
            ])

        def complete(self, messages):
            return next(self.responses)

    report = AgenticInvestigator(
        FakeClient(), tools, max_rounds=3, max_tool_calls=3
    ).investigate("dynamic_code_loading", "Find DexClassLoader")

    output = capsys.readouterr().out
    assert "[LLM RESPONSE 1]" in output
    assert "[TOOL CALL 1/3] search_methods" in output
    assert '"search_string": "DexClassLoader"' in output
    assert "[TOOL RESPONSE E001] search_methods" in output
    assert "[LLM FINAL RESPONSE]" in output
    assert report.evidence[0]["evidence_id"] == "E001"
    assert report.evidence[0]["tool"] == "search_methods"

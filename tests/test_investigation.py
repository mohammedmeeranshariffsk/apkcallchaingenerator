from apkcallchaingenerator.investigation import (
    AgenticInvestigator,
    LocalLlamaCppClient,
    StaticInvestigationTools,
    investigation_report_to_dict,
)
from apkcallchaingenerator.cli import build_parser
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


def test_get_method_returns_correct_method_when_methods_share_smali_file(tmp_path):
    root = tmp_path / "decoded"
    source = root / "smali" / "app" / "Loader.smali"
    source.parent.mkdir(parents=True)
    source.write_text(""".class public Lapp/Loader;
.super Ljava/lang/Object;
.method static constructor <clinit>()V
    .locals 0
    return-void
.end method
.method public maplerepair(Ljava/lang/String;)V
    .locals 1
    const-string v0, "target.dex"
    return-void
.end method
.method public vanishrobot()V
    .locals 0
    invoke-virtual {p0}, Lapp/Loader;->maplerepair(Ljava/lang/String;)V
    return-void
.end method
""", encoding="utf-8")
    methods = extract_smali_tree(root)
    tools = StaticInvestigationTools(root, methods)

    requested = "Lapp/Loader;->maplerepair(Ljava/lang/String;)V"
    result = tools.get_method(requested)
    other = tools.get_method("Lapp/Loader;->vanishrobot()V")

    assert result["found"] is True
    assert result["method"] == requested
    assert ".method public maplerepair(" in result["code"]
    assert "target.dex" in result["code"]
    assert "<clinit>" not in result["code"]
    assert ".method public vanishrobot()V" in other["code"]


def test_search_smali_finds_reflection_api_and_asset_string(tmp_path):
    root = tmp_path / "decoded"
    source = root / "smali" / "app" / "Reflective.smali"
    source.parent.mkdir(parents=True)
    source.write_text(""".class public Lapp/Reflective;
.super Ljava/lang/Object;
.method public load()V
    .locals 1
    const-string v0, "oynGR.json"
    invoke-virtual {v0}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    return-void
.end method
""", encoding="utf-8")
    tools = StaticInvestigationTools(root, extract_smali_tree(root))

    asset = tools.search_smali("oynGR.json")
    reflection = tools.search_smali("Method;->invoke")

    assert asset["total"] == 1
    assert asset["matches"][0]["method"] == "Lapp/Reflective;->load()V"
    assert reflection["total"] == 1


def test_search_and_inspect_decoded_text_asset(tmp_path):
    root, methods = _fixture(tmp_path)
    asset = root / "assets" / "oynGR.json"
    asset.parent.mkdir(parents=True)
    asset.write_text('{"payload":"reference"}', encoding="utf-8")
    tools = StaticInvestigationTools(root, methods)

    matches = tools.search_assets("oynGR.json")
    content = tools.inspect_asset("assets/oynGR.json")

    assert matches["total"] == 1
    assert matches["matches"][0]["path"] == "assets/oynGR.json"
    assert content["text_available"] is True
    assert '"payload"' in content["content"]


def test_inspect_asset_rejects_path_traversal(tmp_path):
    import pytest
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)
    with pytest.raises(ValueError, match="Unsafe asset path"):
        tools.inspect_asset("../outside.txt")


def test_agent_records_tool_failure_and_can_recover_with_search(tmp_path):
    root, methods = _fixture(tmp_path)
    tools = StaticInvestigationTools(root, methods)

    class FakeClient:
        model = "fake-local-model"

        def __init__(self):
            self.responses = iter([
                '{"action":"tool","tool":"get_method","arguments":{"method":"Lapp/Missing;->absent()V"},"reason":"Try exact retrieval"}',
                '{"action":"tool","tool":"search_smali","arguments":{"query":"DexClassLoader"},"reason":"Recover with a source search"}',
                '{"action":"final","assessment":"inconclusive","summary":"The search found no matching loader reference in this fixture.","reasoning":"The initial exact lookup failed and the fallback search returned no matches.","evidence_references":["E001","E002"],"missing_evidence":["A matching method definition"],"limitations":[]}'
            ])

        def complete(self, messages):
            return next(self.responses)

    report = AgenticInvestigator(
        FakeClient(), tools, max_rounds=4, max_tool_calls=4
    ).investigate("dynamic_code_loading", "Find a dynamic loader")

    assert report.rounds == 3
    assert report.evidence[0]["result"]["found"] is False
    assert report.evidence[1]["tool"] == "search_smali"
    assert report.evidence_references == ("E001", "E002")



def test_local_llama_client_timeout_is_configurable_and_defaults_to_25_minutes():
    default_client = LocalLlamaCppClient()
    configured_client = LocalLlamaCppClient(timeout=1800)

    assert default_client.timeout == 1500
    assert configured_client.timeout == 1800


def test_local_llama_client_rejects_non_positive_timeout():
    import pytest

    with pytest.raises(ValueError, match="greater than zero"):
        LocalLlamaCppClient(timeout=0)


def test_cli_exposes_local_timeout_and_defaults_to_25_minutes(tmp_path):
    args = build_parser().parse_args([
        str(tmp_path / "sample.apk"),
        "--local-agentic",
        "--hypothesis", "Inspect dynamic loading",
    ])

    assert args.local_timeout_seconds == 1500


def test_get_method_returns_full_body_by_default(tmp_path):
    root, methods = _fixture(tmp_path)
    source = root / methods[0].smali_file
    content = source.read_text(encoding="utf-8")
    content = content.replace(
        "    return-void\\n",
        "    const-string v0, \"" + ("Y" * 13_000) + "\"\\n    return-void\\n",
        1,
    )
    source.write_text(content, encoding="utf-8")

    tools = StaticInvestigationTools(root, methods)
    method_id = (
        f"{methods[0].method.class_descriptor}->{methods[0].method.name}"
        f"{methods[0].method.descriptor}"
    )
    result = tools.get_method(method_id)

    assert result["found"] is True
    assert len(result["code"]) > 12_000
    assert result["truncated"] is False

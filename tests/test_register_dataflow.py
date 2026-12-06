from pathlib import Path

from apkcallchaingenerator.dataflow.registers import analyze_register_taint
from apkcallchaingenerator.smali import parse_smali_file


def _method(tmp_path: Path, body: str):
    source = tmp_path / "Example.smali"
    source.write_text(
        ".class public Lexample/Example;\n"
        ".super Ljava/lang/Object;\n"
        ".method public collect()V\n"
        "    .locals 5\n"
        + body
        + "\n.end method\n",
        encoding="utf-8",
    )
    return parse_smali_file(source)[0]


def test_source_return_value_propagates_through_object_register_moves(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    move-result-object v1\n"
        "    move-object v2, v1\n"
        "    move-object/from16 v4, v2",
    )

    result = analyze_register_taint(method, {5})

    assert result.tainted_registers == frozenset({"v1", "v2", "v4"})
    assert [step.reason for step in result.steps] == [
        "source_return_value",
        "register_copy",
        "register_copy",
    ]


def test_overwriting_register_from_untainted_register_clears_taint(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    move-result-object v1\n"
        "    move-object v1, v3",
    )

    result = analyze_register_taint(method, {5})

    assert result.tainted_registers == frozenset()
    assert result.steps[-1].reason == "overwrite_from_untainted_register"


def test_non_source_invoke_result_is_not_tainted(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Lexample/Helper;->getValue()Ljava/lang/String;\n"
        "    move-result-object v1",
    )

    result = analyze_register_taint(method, set())

    assert result.tainted_registers == frozenset()


def test_source_call_without_immediate_move_result_does_not_taint_register(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    nop\n"
        "    move-result-object v1",
    )

    result = analyze_register_taint(method, {5})

    assert result.tainted_registers == frozenset()


def test_rejects_source_line_that_is_not_an_invocation(tmp_path: Path):
    method = _method(tmp_path, "    move-object v1, v2")

    try:
        analyze_register_taint(method, {5})
    except ValueError as exc:
        assert "not invocation instructions" in str(exc)
    else:
        raise AssertionError("Expected invalid source line to be rejected")



def test_constant_assignment_overwrites_a_tainted_register(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    move-result-object v1\n"
        "    const-string v1, \"not sms data\"",
    )

    result = analyze_register_taint(method, {5})

    assert result.tainted_registers == frozenset()


def test_string_builder_append_and_to_string_preserve_source_taint(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-interface {v0, v3}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    move-result-object v1\n"
        "    new-instance v2, Ljava/lang/StringBuilder;\n"
        "    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V\n"
        "    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n"
        "    move-result-object v2\n"
        "    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;\n"
        "    move-result-object v4",
    )

    result = analyze_register_taint(method, {5})

    assert {"v1", "v2", "v4"}.issubset(result.tainted_registers)
    assert [step.reason for step in result.steps] == [
        "source_return_value",
        "string_builder_append",
        "string_builder_append_result",
        "string_builder_to_string",
    ]


def test_string_builder_append_of_untainted_value_does_not_taint_builder(tmp_path: Path):
    method = _method(
        tmp_path,
        "    new-instance v2, Ljava/lang/StringBuilder;\n"
        "    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V\n"
        "    const-string v1, \"ordinary text\"\n"
        "    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n"
        "    move-result-object v2\n"
        "    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;\n"
        "    move-result-object v4",
    )

    result = analyze_register_taint(method, set())

    assert result.tainted_registers == frozenset()



def test_taint_survives_conditional_branch_join_when_other_branch_overwrites(tmp_path: Path):
    method = _method(
        tmp_path,
        "    invoke-virtual {v0}, Landroid/database/Cursor;->getString(I)Ljava/lang/String;\n"
        "    move-result-object v1\n"
        "    if-eqz v1, :cond_fallback\n"
        "    goto :join\n"
        "    :cond_fallback\n"
        "    const-string v1, \\"fallback\\"\n"
        "    :join\n"
        "    invoke-static {v1}, Lexample/Sink;->send(Ljava/lang/String;)V\n"
        "    return-void",
    )

    result = analyze_register_taint(method, {5})

    assert "v1" in result.tainted_registers
    assert any(step.reason == "source_return_value" for step in result.steps)

from apkcallchaingenerator.smali.parser import parse_smali_file
from apkcallchaingenerator.dataflow.cfg import build_control_flow_graph


def test_parser_extracts_switch_payload_and_exception_region(tmp_path):
    source = tmp_path / "Switch.smali"
    source.write_text(
        ".class public Lexample/Switch;\n"
        ".super Ljava/lang/Object;\n"
        ".method public static run(I)V\n"
        "    .locals 1\n"
        "    :try_start_0\n"
        "    packed-switch v0, :pswitch_data_0\n"
        "    :try_end_0\n"
        "    return-void\n"
        "    :pswitch_0\n"
        "    return-void\n"
        "    :catch_0\n"
        "    move-exception v0\n"
        "    throw v0\n"
        "    :pswitch_data_0\n"
        "    .packed-switch 0x0\n"
        "        :pswitch_0\n"
        "    .end packed-switch\n"
        "    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0\n"
        ".end method\n",
        encoding="utf-8",
    )
    method = parse_smali_file(source)[0]

    assert method.switch_payloads == ((":pswitch_data_0", (":pswitch_0",)),)
    assert method.exception_regions == ((":try_start_0", ":try_end_0", ":catch_0"),)
    labels = {item.operands[0]: i for i, item in enumerate(method.instructions) if item.opcode == "label"}
    switch_targets = {
        i: dict(method.switch_payloads).get(item.operands[-1], ())
        for i, item in enumerate(method.instructions)
        if item.opcode == "packed-switch"
    }
    exception_edges = {}
    start, end, handler = method.exception_regions[0]
    for i in range(labels[start] + 1, labels[end]):
        if method.instructions[i].opcode != "label":
            exception_edges[i] = (handler,)
    cfg = build_control_flow_graph(
        method.instructions, switch_targets=switch_targets, exception_edges=exception_edges
    )
    switch_index = next(i for i, item in enumerate(method.instructions) if item.opcode == "packed-switch")
    assert labels[":pswitch_0"] in cfg.successors[switch_index] or (
        labels[":pswitch_0"] + 1 in cfg.successors[switch_index]
    )
    assert labels[":catch_0"] + 1 in cfg.successors[switch_index]

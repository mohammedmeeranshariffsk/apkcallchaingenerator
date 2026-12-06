from apkcallchaingenerator.dataflow.cfg import build_control_flow_graph
from apkcallchaingenerator.smali.parser import SmaliInstruction


def ins(op, *operands):
    return SmaliInstruction(op, tuple(operands), 1)


def test_cfg_models_conditional_branch_and_join():
    instructions = (
        ins("if-eqz", "v0", ":else"),
        ins("const/4", "v1", "0x1"),
        ins("goto", ":end"),
        ins("label", ":else"),
        ins("const/4", "v1", "0x2"),
        ins("label", ":end"),
        ins("return-void"),
    )
    cfg = build_control_flow_graph(instructions)
    assert cfg.entry == 0
    assert 1 in cfg.successors[0]
    assert 4 in cfg.successors[0]
    assert 6 in cfg.reachable


def test_cfg_accepts_switch_and_exception_edges():
    instructions = (
        ins("packed-switch", "v0", ":data"),
        ins("return-void"),
        ins("label", ":case"),
        ins("return-void"),
        ins("label", ":handler"),
        ins("move-exception", "v1"),
        ins("throw", "v1"),
    )
    cfg = build_control_flow_graph(
        instructions,
        switch_targets={0: (":case",)},
        exception_edges={0: (":handler",)},
    )
    assert 3 in cfg.successors[0]
    assert 5 in cfg.successors[0]

from apkcallchaingenerator.dataflow.interprocedural import canonicalize_register
from apkcallchaingenerator.smali.parser import parse_smali_file


def test_p_registers_resolve_to_v_frame_registers_with_wide_parameters(tmp_path):
    source = tmp_path / "Alias.smali"
    source.write_text(
        ".class public Lexample/Alias;\n"
        ".super Ljava/lang/Object;\n"
        ".method public process(J[DLjava/lang/String;)V\n"
        "    .locals 3\n"
        "    return-void\n"
        ".end method\n",
        encoding="utf-8",
    )
    method = parse_smali_file(source)[0]

    assert method.register_count == 8
    assert canonicalize_register("p0", method) == "v3"
    assert canonicalize_register("p1", method) == "v4"
    assert canonicalize_register("p2", method) == "v5"
    assert canonicalize_register("p3", method) == "v6"
    assert canonicalize_register("p4", method) == "v7"

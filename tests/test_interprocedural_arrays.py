from apkcallchaingenerator.dataflow.interprocedural import map_invocation_arguments
from apkcallchaingenerator.smali.parser import Invocation, MethodDefinition, MethodReference


def test_wide_primitive_arrays_use_one_register_word():
    reference = MethodReference("Lexample/Helper;", "send", "([J[D)V")
    callee = MethodDefinition(reference, ("public", "static"), "Helper.smali", 1, ())
    invocation = Invocation("invoke-static", reference, ("v1", "v2"), 10)

    bindings = map_invocation_arguments(invocation, callee)

    assert bindings[0].callee_registers == ("p0",)
    assert bindings[1].callee_registers == ("p1",)


def test_non_array_wide_primitive_still_uses_two_register_words():
    reference = MethodReference("Lexample/Helper;", "send", "(J[D)V")
    callee = MethodDefinition(reference, ("public", "static"), "Helper.smali", 1, ())
    invocation = Invocation("invoke-static", reference, ("v1", "v2", "v3"), 10)

    bindings = map_invocation_arguments(invocation, callee)

    assert bindings[0].callee_registers == ("p0", "p1")
    assert bindings[1].callee_registers == ("p2",)

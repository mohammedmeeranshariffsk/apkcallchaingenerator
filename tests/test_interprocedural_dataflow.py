from apkcallchaingenerator.dataflow.interprocedural import map_invocation_arguments
from apkcallchaingenerator.smali.parser import Invocation, MethodDefinition, MethodReference


def _callee(name, descriptor, flags=("public",)):
    reference = MethodReference("Lexample/Helper;", name, descriptor)
    return MethodDefinition(reference, flags, "Helper.smali", 1, ())


def _invoke(callee, registers, opcode="invoke-virtual"):
    return Invocation(opcode, callee.method, registers, 10)


def test_maps_instance_receiver_and_sms_argument_to_parameter_registers():
    callee = _callee("send", "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V")
    invocation = _invoke(callee, ("v4", "p0", "v5", "p1", "v2"))

    bindings = map_invocation_arguments(invocation, callee)

    assert bindings[0].is_receiver
    assert bindings[0].caller_registers == ("v4",)
    assert bindings[0].callee_registers == ("p0",)
    assert bindings[-1].parameter_index == 3
    assert bindings[-1].caller_registers == ("v2",)
    assert bindings[-1].callee_registers == ("p4",)


def test_maps_static_method_arguments_without_receiver():
    callee = _callee("send", "(Ljava/lang/String;I)V", ("public", "static"))
    invocation = _invoke(callee, ("v1", "v2"), "invoke-static")

    bindings = map_invocation_arguments(invocation, callee)

    assert len(bindings) == 2
    assert bindings[0].caller_registers == ("v1",)
    assert bindings[0].callee_registers == ("p0",)
    assert bindings[1].callee_registers == ("p1",)
    assert all(not binding.is_receiver for binding in bindings)


def test_expands_range_invoke_and_maps_wide_parameters():
    callee = _callee("send", "(JLjava/lang/String;)V", ("public", "static"))
    invocation = _invoke(callee, ("v2 .. v4",), "invoke-static/range")

    bindings = map_invocation_arguments(invocation, callee)

    assert bindings[0].caller_registers == ("v2", "v3")
    assert bindings[0].callee_registers == ("p0", "p1")
    assert bindings[1].caller_registers == ("v4",)
    assert bindings[1].callee_registers == ("p2",)


def test_rejects_register_count_that_does_not_match_callee_signature():
    callee = _callee("send", "(Ljava/lang/String;)V", ("public", "static"))
    invocation = _invoke(callee, ("v1", "v2"), "invoke-static")

    try:
        map_invocation_arguments(invocation, callee)
    except ValueError as exc:
        assert "callee requires 1" in str(exc)
    else:
        raise AssertionError("Expected register count mismatch to fail")

from apkcallchaingenerator.pipeline import _extract_java_method


def test_extract_java_method_returns_matching_declaration_and_body():
    source = """
    class Sample {
        private String getPayload(int id) {
            return String.valueOf(id);
        }
        void caller() {
            getPayload(3);
        }
    }
    """
    result = _extract_java_method(source, "getPayload")
    assert result is not None
    assert "private String getPayload" in result
    assert "return String.valueOf(id);" in result
    assert "void caller" not in result


def test_extract_java_method_returns_none_when_method_missing():
    assert _extract_java_method("class Sample { void other() {} }", "missing") is None

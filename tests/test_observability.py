from apkcallchaingenerator.observability import configure_phoenix_tracing


def test_phoenix_tracing_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("PHOENIX_ENABLED", raising=False)

    assert configure_phoenix_tracing() is False


def test_phoenix_tracing_can_be_explicitly_disabled(monkeypatch):
    monkeypatch.setenv("PHOENIX_ENABLED", "true")

    assert configure_phoenix_tracing(enabled=False) is False

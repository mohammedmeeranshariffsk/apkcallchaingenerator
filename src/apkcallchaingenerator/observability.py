"""Optional Arize Phoenix tracing for Google GenAI requests.

Tracing is opt-in. Prompt and response content are hidden by default because
candidate evidence may contain proprietary or sensitive APK code.
"""

from __future__ import annotations

import atexit
import os
from threading import Lock
from typing import Any

_lock = Lock()
_configured = False
_tracer_provider: Any | None = None
_shutdown_registered = False


class PhoenixConfigurationError(RuntimeError):
    """Raised when Phoenix tracing is enabled but cannot be configured."""


def configure_phoenix_tracing(
    *,
    enabled: bool | None = None,
    endpoint: str | None = None,
    capture_content: bool | None = None,
) -> bool:
    """Configure Google GenAI OpenInference tracing once.

    Environment:
      PHOENIX_ENABLED=true enables tracing.
      PHOENIX_COLLECTOR_ENDPOINT defaults to http://127.0.0.1:4317.
      PHOENIX_CAPTURE_CONTENT=true records prompt/response content; default false.
    """
    global _configured, _tracer_provider, _shutdown_registered

    if enabled is None:
        enabled = os.getenv("PHOENIX_ENABLED", "").strip().lower() in {
            "1", "true", "yes", "on"
        }
    if not enabled:
        return False

    with _lock:
        if _configured:
            return True

        endpoint = endpoint or os.getenv(
            "PHOENIX_COLLECTOR_ENDPOINT", "http://127.0.0.1:4317"
        )
        if capture_content is None:
            capture_content = os.getenv(
                "PHOENIX_CAPTURE_CONTENT", ""
            ).strip().lower() in {"1", "true", "yes", "on"}

        try:
            from opentelemetry import trace
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
                OTLPSpanExporter,
            )
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
            from openinference.instrumentation import TraceConfig
            from openinference.instrumentation.google_genai import (
                GoogleGenAIInstrumentor,
            )
        except ImportError as exc:
            raise PhoenixConfigurationError(
                'Phoenix tracing dependencies are missing. Install with: '
                'python -m pip install -e ".[observability]"'
            ) from exc

        provider = TracerProvider(
            resource=Resource.create({"service.name": "apkcallchaingenerator"})
        )
        provider.add_span_processor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint))
        )
        trace.set_tracer_provider(provider)

        try:
            GoogleGenAIInstrumentor().instrument(
                tracer_provider=provider,
                config=TraceConfig(
                    hide_inputs=not capture_content,
                    hide_outputs=not capture_content,
                ),
            )
        except Exception as exc:
            provider.shutdown()
            raise PhoenixConfigurationError(
                f"Could not initialise Google GenAI tracing: {exc}"
            ) from exc

        _tracer_provider = provider
        _configured = True
        if not _shutdown_registered:
            atexit.register(shutdown_phoenix_tracing)
            _shutdown_registered = True
        return True


def shutdown_phoenix_tracing() -> None:
    """Flush and shut down the exporter during process teardown.

    OpenTelemetry SDK instrumentation is process-global, so tracing is not
    reconfigured after shutdown in the same process.
    """
    global _tracer_provider
    with _lock:
        if _tracer_provider is not None:
            _tracer_provider.shutdown()
            _tracer_provider = None

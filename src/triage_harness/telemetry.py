"""OpenTelemetry tracing.

Span names and attributes follow the OpenTelemetry GenAI semantic conventions
where they exist (``gen_ai.*``) and a ``triage.*`` namespace for harness
concepts. Prompt and completion *content* is not recorded unless
``TRIAGE_TRACE_CONTENT=1``: alerts carry user names, hostnames and sometimes
secrets, and trace backends are rarely governed like case data is.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
)

_TRACER_NAME = "triage_harness"
_configured = False


def configure(exporter: str | SpanExporter | None = None, service_name: str = "triage-harness") -> TracerProvider:
    """Configure a tracer provider once per process.

    exporter: "console", "otlp", "none", a SpanExporter instance, or None to read
    TRIAGE_OTEL_EXPORTER (default "none").
    """
    global _configured
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    exporter = exporter if exporter is not None else os.getenv("TRIAGE_OTEL_EXPORTER", "none")
    if isinstance(exporter, SpanExporter):
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    elif exporter == "console":
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    elif exporter == "otlp":
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # type: ignore

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    if not _configured:
        trace.set_tracer_provider(provider)
        _configured = True
    return provider


def tracer() -> trace.Tracer:
    return trace.get_tracer(_TRACER_NAME)


def record_content() -> bool:
    return os.getenv("TRIAGE_TRACE_CONTENT") == "1"


@contextmanager
def span(name: str, **attrs: Any):
    with tracer().start_as_current_span(name) as s:
        for k, v in attrs.items():
            if v is not None:
                s.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else str(v))
        yield s

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from triage_harness import telemetry
from triage_harness.platform import build_platform
from triage_harness.tools.soc import World

_EXPORTER = InMemorySpanExporter()
telemetry.configure(_EXPORTER)


@pytest.fixture
def spans():
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


@pytest.fixture
def platform(tmp_path):
    return build_platform(world=World(out=tmp_path))

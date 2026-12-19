"""Exercise native timing validation without requiring an IDA license."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from benchmarks import ida_latency
from idanalysister import Concrete


@pytest.mark.parametrize("cache", ["warm", "cold"])
def test_nearest_rank_excludes_the_first_iteration(monkeypatch, cache):
    session = MagicMock()
    ex = session.return_value.__enter__.return_value
    ex.extract_call.return_value = SimpleNamespace(arguments=[SimpleNamespace(index=0, raw_value=Concrete(7))])
    monkeypatch.setattr(ida_latency, "ParamExtractor", session)
    times = iter(n for dt in [999, *range(1, 101)] for n in (0, dt * 1000000))
    monkeypatch.setattr(ida_latency, "perf_counter_ns", lambda: next(times))
    result = ida_latency.measure(1, None, (7,), iterations=100, trace=True, cache=cache)
    assert result["mean_ms"] == 50.5 and result["p95_ms"] == 95
    assert ex.extract_call.call_count == 101
    assert session.call_count == (1 if cache == "warm" else 102)
    assert session.return_value.__exit__.call_count == session.call_count


@pytest.mark.parametrize("index,value", [(1, 1), (0, True), (0, 1.0), (0, 2)])
def test_incorrect_answers_cannot_be_timed(monkeypatch, index, value):
    session = MagicMock()
    session.return_value.__enter__.return_value.extract_call.return_value = SimpleNamespace(
        arguments=[SimpleNamespace(index=index, raw_value=Concrete(value))]
    )
    monkeypatch.setattr(ida_latency, "ParamExtractor", session)
    with pytest.raises(ValueError):
        ida_latency.measure(1, None, (1,), iterations=2, trace=False, cache="warm")


def test_absolute_limit_and_missing_native_environment(monkeypatch):
    monkeypatch.setattr(ida_latency, "run", lambda _: {"results": [{"p95_ms": 1.0}]})
    assert ida_latency.main(["--json", "--max-p95-ms", "1"]) == 0
    assert ida_latency.main(["--json", "--max-p95-ms", "0.99"]) == 1
    for option in (["--iterations", "0"], ["--max-p95-ms", "nan"]):
        with pytest.raises(SystemExit, match="2"):
            ida_latency.main(option)
    monkeypatch.setattr(ida_latency, "run", lambda _: pytest.skip("unavailable"))
    with pytest.raises(SystemExit, match="2"):
        ida_latency.main([])

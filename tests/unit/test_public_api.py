"""Freeze 3.0 and check the 1.0 and 2.0 public compatibility fixtures independently."""

import csv
import inspect
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import replace
from enum import Enum
from pathlib import Path

import pytest

import idanalysister as api
from idanalysister import extensions

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "tests" / "contracts"


def _signature(obj, *, legacy=False):
    signature = inspect.signature(obj)
    parameters = []
    for param in signature.parameters.values():
        if legacy and param.name in {
            "scope", "return_trace", "return_policy", "assumption", "truncated", "coverage",
            "limit", "stop_ea", "evidence",
        } and (
            obj in (api.ExtractionReport, api.ArgumentResult, api.ParamExtractor)
            or getattr(obj, "__name__", None) in {"filter", "deduplicate", "group_by_argument"}
        ):
            assert param.default is not inspect.Parameter.empty
            continue
        default = param.default
        if isinstance(default, Enum):
            # Enum ordinals are private. Reports carry member names.
            default = f"{type(default).__name__}.{default.name}"
        parameters.append(param.replace(annotation=inspect.Parameter.empty, default=default))
    return str(signature.replace(parameters=parameters, return_annotation=inspect.Signature.empty))


def public_api(*, legacy=False):
    """Capture call shapes and defaults without interpreter-specific annotation formatting."""
    result = {}
    for module in (api, extensions):
        assert len(module.__all__) == len(set(module.__all__))
        for name in sorted(module.__all__):
            obj = getattr(module, name)
            key = f"{module.__name__}.{name}"
            if inspect.isfunction(obj):
                result[key] = _signature(obj)
            elif inspect.isclass(obj):
                if issubclass(obj, Enum):
                    result[key] = {k: v.value if isinstance(v, str) else k for k, v in obj.__members__.items()}
                elif issubclass(obj, BaseException):
                    result[key] = obj.__base__.__name__
                else:
                    result[key] = _signature(obj, legacy=legacy)
                    for method, value in inspect.getmembers(obj):
                        if method.startswith("_"):
                            continue
                        if isinstance(value, property):
                            result[key + "." + method] = "property"
                        elif inspect.isfunction(value) or inspect.ismethod(value):
                            result[key + "." + method] = _signature(value, legacy=legacy)
            else:
                result[key] = type(obj).__name__
    return result


def test_public_names_signatures_defaults_and_enums():
    expected = json.loads((CONTRACTS / "api-v1.json").read_bytes())
    actual = public_api(legacy=True)
    # A new method or export is additive. Review signature changes explicitly.
    for key, signature in expected.items():
        assert actual.get(key) == signature, key


def test_public_api_v2_contract():
    actual = public_api()
    for name, signature in json.loads((CONTRACTS / "api-v2.json").read_bytes()).items():
        assert actual.get(name) == signature, name


def test_public_api_v3_contract():
    assert public_api() == json.loads((CONTRACTS / "api-v3.json").read_bytes())


def test_release_metadata_and_offline_import():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert api.__version__ == project["version"]
    assert re.fullmatch(r"3\.\d+\.\d+", api.__version__)
    assert api.API_VERSION == tuple(map(int, api.__version__.split(".")[:2]))
    assert api.REPORT_SCHEMA_VERSION == 1
    code = (
        "import sys; sys.path.insert(0,sys.argv[1]); from idanalysister import *; "
        "from idanalysister.extensions import *; "
        "assert not any(name.startswith('ida_') or name=='idapro' for name in sys.modules)"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "src")], check=True)


def report_example():
    value = api.Concrete(1)
    reason = api.Unknown(api.UnknownReason.NO_DEFINITION_FOUND)
    trace = api.ArgumentTrace(candidates=(api.Candidate(value, (0x10,)),), is_complete=True)
    arg = api.ArgumentResult(0, value, value, trace=trace, comparison=api.EngineComparison(value, reason))
    return api.BatchReport(
        (api.ExtractionReport(0x40, (api.CallSiteResult(0x20, 0x40, (arg,), 0x10),)),),
        requested_targets=(0x40,),
    )


def review_example(tmp_path):
    """Keep a portable session, projection, v2 CSV schema and call record together."""
    original = report_example()
    scope = api.QueryScope("known_references", "cdecl", 1, "balanced", "compare", True, True)
    target, = original.reports
    site, = target.call_sites
    arg, = site.arguments
    trace = api.ReturnTrace(api.Symbolic("ret(0x14)"), api.Concrete(1), (
        api.ReturnStep(0x14, 0x50, (api.Concrete(0),), "arg0 + 1", api.Concrete(1), 0),
    ))
    site = replace(site, arguments=(replace(arg, return_trace=trace),))
    report = replace(original, reports=(replace(target, scope=scope, call_sites=(site,)),))
    book = api.ReviewSession("fixture", architecture="x86")
    book.record(report)
    book.annotate(0x40, 0x20, 0, decision="confirmed", comment="one")
    book.set_preset(api.SignaturePreset(0x40, "cdecl", 1))
    book.set_build(api.BuildIdentity("example", "first", 0))
    path = tmp_path / "calls.csv"
    report.export_csv(path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        header = next(csv.reader(stream))
    return dict(columns=header, report=report.to_dict(), session=book.to_dict(),
                preview=api.redacted_preview(report, session=book).to_dict(),
                settings=api.migrate_config({"convention": "cdecl", "num_args": 1}, architecture="x86"))


def test_v2_report_history_settings_and_csv_contract(tmp_path):
    expected = json.loads((CONTRACTS / "report-v2.json").read_bytes())
    assert review_example(tmp_path) == expected
    assert api.read_report(expected["report"]).to_dict() == expected["report"]
    path = tmp_path / "history.json"
    path.write_text(json.dumps(expected["session"]), encoding="utf-8")
    history = api.ReviewSession.open(path, database_id="fixture")
    assert history.current.report.to_dict() == expected["report"]
    assert history.to_dict() == expected["session"]
    assert api.migrate_config(expected["settings"]) == expected["settings"]


def test_report_contract_and_csv_header(tmp_path):
    expected = json.loads((CONTRACTS / "report-v1.json").read_bytes())
    report = report_example()
    encoded = json.loads(report.to_json())
    review = encoded["reports"][0]["call_sites"][0]["arguments"][0].pop("review")
    assert review["coverage"] == "complete" and review["unique"] is True
    assert encoded == expected["report"]
    path = tmp_path / "report.csv"
    report.export_csv(path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        header = next(csv.reader(stream))
        assert header[:len(expected["columns"])] == expected["columns"]
        assert header[len(expected["columns"]):] == [
            "query_scope", "raw_coverage", "raw_unique", "interpretation", "stop_ea",
            "last_definition", "limits", "suggestion", "return_trace",
        ]


@pytest.mark.parametrize(
    "bad",
    [
        {"max_steps": False},
        {"max_blocks": 2.5},
        {"cache_size": -1},
        {"use_hexrays_fallback": "false"},
    ],
)
def test_constructor_rejects_ambiguous_limits_and_options(port, bad):
    with pytest.raises(ValueError):
        api.ParamExtractor(port, **bad)


def test_zero_limits_and_legacy_positional_arguments(port):
    with api.ParamExtractor(port, None, 0, 0, 0, False) as ex:
        assert ex.analysis_mode is api.AnalysisMode.BALANCED
        assert ex.engine_mode == "raw"
        assert ex.build_from_config({"convention": "cdecl", "num_args": 2}) == (api.CDECL, 2, {})

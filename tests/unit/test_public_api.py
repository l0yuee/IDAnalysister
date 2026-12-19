"""Reviewable snapshots of supported 1.x Python and report interfaces."""

import csv
import inspect
import json
import re
import subprocess
import sys
import tomllib
from enum import Enum
from pathlib import Path

import pytest

import idanalysister as api
from idanalysister import extensions

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "tests" / "contracts"


def _signature(obj):
    signature = inspect.signature(obj)
    parameters = []
    for param in signature.parameters.values():
        default = param.default
        if isinstance(default, Enum):
            # Enum ordinals are private. Reports carry member names.
            default = f"{type(default).__name__}.{default.name}"
        parameters.append(param.replace(annotation=inspect.Parameter.empty, default=default))
    return str(signature.replace(parameters=parameters, return_annotation=inspect.Signature.empty))


def public_api():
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
                    result[key] = _signature(obj)
                    for method, value in inspect.getmembers(obj):
                        if method.startswith("_"):
                            continue
                        if isinstance(value, property):
                            result[key + "." + method] = "property"
                        elif inspect.isfunction(value) or inspect.ismethod(value):
                            result[key + "." + method] = _signature(value)
            else:
                result[key] = type(obj).__name__
    return result


def test_public_names_signatures_defaults_and_enums():
    expected = json.loads((CONTRACTS / "api-v1.json").read_bytes())
    actual = public_api()
    # A new method or export is additive. Review signature changes explicitly.
    for key, signature in expected.items():
        assert actual.get(key) == signature, key


def test_release_metadata_and_offline_import():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert api.__version__ == project["version"]
    assert re.fullmatch(r"1\.\d+\.\d+", api.__version__)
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


def test_report_contract_and_csv_header(tmp_path):
    expected = json.loads((CONTRACTS / "report-v1.json").read_bytes())
    report = report_example()
    assert json.loads(report.to_json()) == expected["report"]
    path = tmp_path / "report.csv"
    report.export_csv(path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        assert next(csv.reader(stream)) == expected["columns"]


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

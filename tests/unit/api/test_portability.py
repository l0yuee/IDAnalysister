"""Offline migration uses a new file and keeps the v1 decoder independent of IDA."""
import json

import pytest

from benchmarks.scale import _source, run
from idanalysister import (
    AAPCS64, CDECL, CONFIG_VERSION, Concrete, ParamExtractor, ReviewSession, build_from_config,
    migrate_config, migrate_report,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.migrate import main


def test_config_migration_retains_identity_and_normalizes_keys():
    original = dict(convention="cdecl", num_args=2, arg_types={1: {"type": "integer", "hex": True}})
    data = migrate_config(original, architecture="x86")
    assert data["schema_version"] == CONFIG_VERSION == 2
    assert data["query"]["arg_types"]["1"]["hex"] is True
    assert migrate_config(data) == data
    assert build_from_config(data)[:2] == (CDECL, 2)
    with ParamExtractor(FakeIdaPort(pointer_size=4)) as ex:
        assert ex.build_from_config(data)[:2] == (CDECL, 2)
    with ParamExtractor(FakeIdaPort(architecture="aarch64")) as ex:
        with pytest.raises(ValueError, match="different architecture"):
            ex.build_from_config(data)
        arm = migrate_config({"convention": "aapcs64", "num_args": 12}, architecture="aarch64")
        assert ex.build_from_config(arm)[:2] == (AAPCS64, 12)
    data["query"]["arg_types"]["1"]["hex"] = False
    assert original["arg_types"][1]["hex"] is True


@pytest.mark.parametrize("config", [
    {"schema_version": True}, {"schema_version": 3}, {"schema_version": 2, "type": "AnalysisConfig"},
    {"convention": "aapcs64"}, {"convention": "ms_x64"},
    {"extensions": ["untrusted"]}, {"arg_types": {0: {}, "0": {}}},
    {"num_args": False}, {"type": "AnalysisConfig", "schema_version": 2, "architecture": "auto",
                          "query": {"extra": "unknown"}},
])
def test_invalid_or_incompatible_configuration_rejected(config):
    with pytest.raises(ValueError):
        migrate_config(config, architecture="x86")


def test_cli_preserves_files_and_can_reopen_the_migrated_snapshot(tmp_path):
    from idanalysister import ArgumentResult, CallSiteResult, ExtractionReport

    arg = ArgumentResult(0, Concrete(4), Concrete(4))
    report = ExtractionReport(6, (CallSiteResult(5, 6, (arg,)),))
    source, target = tmp_path / "old.json", tmp_path / "new.json"
    report.export_json(source)
    original = source.read_bytes()
    with pytest.raises(SystemExit):
        main(["report", str(source), str(source)])
    assert source.read_bytes() == original
    assert main(["report", str(source), str(target), "--database-id", "demo"]) == 0
    book = ReviewSession.open(target, database_id="demo")
    assert book.current.report == report
    assert migrate_report(report.to_dict()).current.report == report
    assert book.current.report.call_sites[0].arguments[0].review.coverage == "uncollected"
    assert source.read_bytes() == original
    settings = tmp_path / "settings.json"
    settings.write_text('{"convention":"cdecl","num_args":1}', encoding="utf-8")
    dest = tmp_path / "v2.json"
    assert main(["config", str(settings), str(dest), "--architecture", "x86"]) == 0
    assert build_from_config(json.loads(dest.read_bytes())) == (CDECL, 1, {})


def test_interruption_and_recovery_timed_on_odd_number_of_sites():
    report = run(17)
    assert report["adapter"] == "simulated" and report["progress"]["equals_fresh"] is True
    assert report["progress"]["reused_sites"] == 8
    assert len(report["measurements"]) == 4
    assert all(row["steps"] == 17 for row in report["measurements"])
    assert all(row["cancel_ms"] >= 0 for row in report["measurements"])
    assert all(row["peak_python_bytes"] is None or row["peak_python_bytes"] > 0
               for row in report["measurements"])
    assert _source(67).count("call marker") == 67
    with pytest.raises(ValueError):
        run(True)
    with pytest.raises(ValueError):
        run(10, hexrays=True)

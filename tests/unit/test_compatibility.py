"""Session diagnostics work offline, with older API surfaces and with partial installs."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from idanalysister import check_compatibility, compatibility
from idanalysister.adapters import hexrays_backend


@pytest.fixture
def modules(monkeypatch):
    available = {
        name: SimpleNamespace(**dict.fromkeys(names, bool)) for name, names in compatibility._REQUIRED.items()
    }
    available["ida_kernwin"] = SimpleNamespace(
        get_kernel_version=lambda: "9.3",
        is_idaq=lambda: True,
        Choose=bool,
        Form=bool,
        UI_Hooks=bool,
        register_action=bool,
        register_timer=bool,
    )
    available["ida_ida"] = SimpleNamespace(
        inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: False, inf_is_32bit_exactly=lambda: True
    )
    monkeypatch.setattr(compatibility, "_module", available.get)
    return available


@pytest.mark.parametrize("version", ["9.3", "9.4", "9.10.2", "10.0"])
@pytest.mark.parametrize("bits", [32, 64])
def test_optional_components_are_independent_of_basic_support(modules, monkeypatch, version, bits):
    modules["ida_kernwin"].get_kernel_version = lambda: version
    modules["ida_ida"].inf_is_64bit = lambda: bits == 64
    probe = Mock(return_value=False)
    monkeypatch.setattr(hexrays_backend, "available", probe)
    report = check_compatibility()
    assert report.compatible and report.bits == bits and report.ui_available
    assert report.hexrays_available is None
    probe.assert_not_called()
    del modules["ida_kernwin"].Choose
    second = check_compatibility(probe_hexrays=True)
    assert second.compatible and not second.ui_available and second.hexrays_available is False
    probe.assert_called_once_with()


@pytest.mark.parametrize("version", ["9.2", "9.30bad", "", None, 42, "private detail"])
def test_old_or_invalid_versions_are_diagnosed_without_repeating_private_text(modules, version):
    modules["ida_kernwin"].get_kernel_version = lambda: version
    report = check_compatibility(probe_hexrays=True)
    assert not report.compatible and report.hexrays_available is None
    assert report.issues == ("unsupported_ida",)
    assert "private detail" not in repr(report)


def test_unsupported_architecture_or_incomplete_port(modules):
    modules["ida_ida"].inf_get_procname = lambda: "ARM"
    modules["ida_ida"].inf_is_32bit_exactly = lambda: False
    modules["ida_idp"] = None
    modules["ida_ua"].decode_insn = None
    result = check_compatibility()
    assert result.bits is None and result.processor == "ARM"
    assert set(result.issues) == {
        "unsupported_processor",
        "unsupported_bitness",
        "missing_api:ida_idp",
        "missing_api:ida_ua",
    }


def test_address_interfaces_work_without_legacy_function_pointers(modules):
    modules["ida_funcs"] = SimpleNamespace(get_func_start=bool, get_func_entry_info=bool, func_entry_info_t=bool)
    modules["ida_frame"] = SimpleNamespace(get_func_spd=bool)
    modules["ida_gdl"] = SimpleNamespace(qflow_chart_ea_t=bool)
    assert check_compatibility().compatible
    modules["ida_frame"] = SimpleNamespace(get_spd=bool)
    modules["ida_gdl"] = SimpleNamespace(FlowChart=bool)
    assert set(check_compatibility().issues) == {"missing_api:ida_frame", "missing_api:ida_gdl"}


def test_absent_kernel_and_raising_probes_are_safe(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_kernwin", None)
    report = check_compatibility()
    assert report.issues == ("ida_unavailable",)
    assert not report.ui_available and report.hexrays_available is None
    with pytest.raises(ValueError):
        check_compatibility(probe_hexrays=1)

    class Broken:
        def __getattr__(self, item):
            raise RuntimeError("private detail")

    monkeypatch.setattr(compatibility, "_module", lambda _: Broken())
    report = check_compatibility()
    assert not report.compatible and "private detail" not in repr(report)
    assert not report.ui_available

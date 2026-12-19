"""Checks for values supplied by the optional decompiler fallback."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from idanalysister.adapters.hexrays_backend import HexraysBackend
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueKind


@pytest.mark.parametrize("modern", [True, False])
@pytest.mark.parametrize("present", [True, False])
def test_decompiler_uses_the_matching_function_api(monkeypatch, modern, present):
    backend = HexraysBackend()
    function = 0x2000 if modern else SimpleNamespace(start_ea=0x2000)
    lookup = Mock(return_value=function if present else -1 if modern else None)
    decompile = Mock(return_value=SimpleNamespace(mba="microcode"))
    funcs = SimpleNamespace(**{("get_func_start" if modern else "get_func"): lookup})
    hx = SimpleNamespace(DECOMP_NO_WAIT=8, **{("decompile_function" if modern else "decompile_func"): decompile})
    monkeypatch.setitem(sys.modules, "ida_funcs", funcs)
    monkeypatch.setitem(sys.modules, "ida_idaapi", SimpleNamespace(BADADDR=-1))
    monkeypatch.setitem(sys.modules, "ida_hexrays", hx)
    read = Mock(return_value={0: Concrete(1)})
    monkeypatch.setattr(backend, "_read_call_args", read)
    answer = backend.resolve_call_args(0x2010, 1)
    lookup.assert_called_once_with(0x2010)
    if present:
        decompile.assert_called_once_with(function, None, 8)
        read.assert_called_once_with("microcode", 0x2010, 1)
        assert answer == {0: Concrete(1)}
    else:
        decompile.assert_not_called()
        assert answer is None


@pytest.mark.parametrize(
    "size,width,value",
    [
        (4, 8, 1.25),
        (10, 10, 1.25),
        (8, 8, float("inf")),
        (4, 4, float("nan")),
        (4, 4, 1e100),
        (8, 8, 1),
        (4, 4, True),
    ],
)
def test_malformed_microcode_float_is_unknown(monkeypatch, size, width, value):
    monkeypatch.setitem(sys.modules, "ida_hexrays", SimpleNamespace(mop_n=1, mop_fn=2))
    data = SimpleNamespace(nbytes=width, fnum=SimpleNamespace(float=value))
    mop = SimpleNamespace(t=2, size=size, fpc=data)
    assert isinstance(HexraysBackend._mop_to_value(mop), Unknown)


def test_mop_width_controls_integer_and_float_recovery(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_hexrays", SimpleNamespace(mop_n=1, mop_fn=2))
    data = SimpleNamespace(nbytes=4, fnum=SimpleNamespace(float=1.0 + 2.0**-26))
    mop = SimpleNamespace(t=2, size=4, fpc=data)
    assert HexraysBackend._mop_to_value(mop) == Concrete(1.0, ValueKind.FLOAT)
    wide = SimpleNamespace(t=1, size=16, nnn=SimpleNamespace(value=1))
    assert isinstance(HexraysBackend._mop_to_value(wide), Unknown)


@pytest.mark.parametrize(
    "missing, writable, raw, reason",
    [
        (None, None, b"\x34\x12", None),
        (1, None, b"\x34\x00", UnknownReason.MEMORY_READ_FAILED),
        (None, None, b"\x34", UnknownReason.MEMORY_READ_FAILED),
        (None, 1, b"\x34\x12", UnknownReason.MUTATED_MEMORY_CONTENT),
    ],
)
def test_global_requires_every_byte_to_be_loaded_and_read_only(monkeypatch, missing, writable, raw, reason):
    base = 0x1000
    memory = SimpleNamespace(is_loaded=lambda ea: ea - base != missing, get_bytes=lambda ea, size: raw)
    segments = SimpleNamespace(
        SEGPERM_WRITE=2, getseg=lambda ea: SimpleNamespace(perm=6 if ea - base == writable else 4)
    )
    monkeypatch.setitem(sys.modules, "ida_bytes", memory)
    monkeypatch.setitem(sys.modules, "ida_segment", segments)
    result = HexraysBackend._global_contents(base, 2)
    if reason is None:
        assert result == MemoryRef(addr=base, value=Concrete(0x1234))
    else:
        assert isinstance(result, Unknown) and result.reason is reason

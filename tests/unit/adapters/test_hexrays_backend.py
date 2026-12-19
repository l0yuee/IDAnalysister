"""Checks for values supplied by the optional decompiler fallback."""

import sys
from types import SimpleNamespace

import pytest

from idanalysister.adapters.hexrays_backend import HexraysBackend
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Unknown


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

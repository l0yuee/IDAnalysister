"""Register-number aliases in the IDA adapter, using a stub processor."""

import sys
from types import SimpleNamespace

from idanalysister.adapters.ida_port_impl import IdaPortImpl


def test_named_register_width_accounts_for_shared_and_dedicated_numbers(monkeypatch):
    names = {1: "al", 2: "ax", 4: "eax", 8: "rax"}
    numbers = {"al": 16, "ah": 20, "ax": 0, "eax": 0, "rax": 0}
    idp = SimpleNamespace(
        str2reg=lambda name: numbers.get(name.lower(), -1),
        get_reg_name=lambda reg, size: {16: "al", 20: "ah"}.get(reg, names[size]),
    )
    monkeypatch.setitem(sys.modules, "ida_idp", idp)
    port = IdaPortImpl()
    assert [port.register_size_by_name(n) for n in ("AL", "ah", "ax", "eax", "rax")] == [1, 1, 2, 4, 8]
    assert port.register_size_by_name("missing") is None

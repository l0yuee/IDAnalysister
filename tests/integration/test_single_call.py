"""Check the public one-site API against assembled direct and tail transfers."""

import pytest

from idanalysister import CDECL, ParamExtractor

from .conftest import function_ea, open_fixture

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def calls():
    with open_fixture("callsites32"):
        yield


@pytest.mark.parametrize(
    "caller, mnemonic, values",
    [
        ("push_two", "call", [0x11, 0x22]),
        ("tail_esp", "jmp", [0x41, 0x42]),
        ("tail_ebp", "jmp", [0x51, 0x52]),
    ],
)
def test_extract_single_call_without_xrefs(calls, caller, mnemonic, values, monkeypatch):
    import idautils
    import idc

    ex = ParamExtractor()
    monkeypatch.setattr(ex.port, "code_refs_to", lambda _: pytest.fail("unexpected xref scan"))
    (ea,) = (ea for ea in idautils.FuncItems(function_ea(caller)) if idc.print_insn_mnem(ea) == mnemonic)
    site = ex.extract_call(ea, convention=CDECL, num_args=2, trace=True)
    assert site.func_ea == function_ea("target")
    assert [arg.raw_value.value for arg in site.arguments] == values
    assert all(arg.is_unique for arg in site.arguments)
    for arg in site.arguments:
        assert any(e.kind == "tail_call" for e in arg.evidence) == (mnemonic == "jmp")
        assert not any(e.kind == "indirect_target" for e in arg.evidence)
    with pytest.raises(ValueError, match="instruction head"):
        ex.extract_call(ea + 1, site.func_ea, CDECL, 2)


def test_loop_back_edge_is_not_a_tail_call(calls):
    import idautils
    import idc

    entry = function_ea("self_loop")
    (ea,) = (ea for ea in idautils.FuncItems(entry) if idc.print_insn_mnem(ea) == "jmp")
    with pytest.raises(ValueError, match="tail jump"):
        ParamExtractor().extract_call(ea, convention=CDECL, num_args=1)

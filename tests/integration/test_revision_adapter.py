"""Check real x86 call metadata on a disposable, non-executed fixture."""

import pytest

from idanalysister.adapters.ida_port_impl import IdaPortImpl

from .conftest import open_fixture, symbol_ea

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def revision32():
    with open_fixture("revision32"):
        yield


def test_pc_thunk_probe_inspects_only_the_callee_entry(revision32, monkeypatch):
    import ida_ua

    decode = ida_ua.decode_insn
    visited = []

    def count(insn, ea):
        visited.append(ea)
        return decode(insn, ea)

    monkeypatch.setattr(ida_ua, "decode_insn", count)
    pc = symbol_ea("chain_head")
    call = IdaPortImpl().decode_at(pc)
    assert call.is_call and not call.call_results
    assert visited == [pc, call.operand(0).addr]


def test_only_a_plain_stack_load_can_return_the_callers_pc(revision32):
    port = IdaPortImpl()
    valid = port.decode_at(symbol_ea("call_stack"))
    assert valid.call_results == ((port.register_by_name("eax"), valid.next_ea),)
    assert not port.decode_at(symbol_ea("call_tls")).call_results
    assert not port.decode_at(symbol_ea("call_sp")).call_results


def test_stack_probe_names_are_not_prefixes(revision32):
    port = IdaPortImpl()
    assert port.decode_at(symbol_ea("call_probe")).moves_stack_pointer
    assert not port.decode_at(symbol_ea("call_allocation")).moves_stack_pointer


def test_external_tail_exit_does_not_import_another_callers_predecessors(revision32):
    port = IdaPortImpl()
    target = symbol_ea("tail_target")
    for name in ("tail_left", "tail_right"):
        caller = symbol_ea(name)
        blocks = port.get_flowchart_blocks(caller)
        exit_node, = (block for block in blocks if block.start_ea == target)
        assert exit_node.start_ea == exit_node.end_ea
        assert exit_node.pred_starts == (caller,)

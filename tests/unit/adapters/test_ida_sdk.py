"""Keep address-based SDK reads and the previous pointer APIs interoperable."""
import sys
from types import SimpleNamespace as NS

import pytest

from idanalysister.adapters.ida_port_impl import IdaPortImpl
from idanalysister.core.ida_types import BasicBlockInfo

BAD = 2**64 - 1


def _install(monkeypatch, **modules):
    monkeypatch.setitem(sys.modules, "ida_idaapi", NS(BADADDR=BAD))
    no_references = dict.fromkeys(("get_first_fcref_to", "get_first_dref_to"), lambda ea: BAD)
    monkeypatch.setitem(sys.modules, "ida_xref", NS(**no_references))
    for name, attributes in modules.items():
        monkeypatch.setitem(sys.modules, "ida_" + name, NS(**attributes))
    return IdaPortImpl()


def _member():
    element = NS(is_array=lambda: False, is_partial=lambda: False, is_floating=lambda: False)
    array = NS(is_array=lambda: True, get_array_element=lambda: element)
    return NS(offset=8, size=32, type=array, is_special_member=lambda: False)


def test_legacy_pointers_remain_available(monkeypatch):
    function = NS(start_ea=0, end_ea=4)
    first = NS(start_ea=0, end_ea=2, preds=lambda: (), succs=lambda: (second,))
    second = NS(start_ea=2, end_ea=4, preds=lambda: (first,), succs=lambda: ())
    frame = NS(get_func_frame=lambda fn: fn is function, get_udt_details=lambda rows: True)
    port = _install(
        monkeypatch,
        funcs=dict(get_func=lambda ea: function if 0 <= ea < 4 else None),
        frame=dict(get_spd=lambda fn, ea: -4 if fn is function else None, frame_off_retaddr=lambda fn: 8),
        typeinf=dict(tinfo_t=lambda: frame, udt_type_data_t=lambda: [_member()]),
        gdl=dict(FlowChart=lambda f: (first, second) if f is function else ()),
    )
    assert port.get_func_start(0) == 0 and port.get_func_end(1) == 4
    assert port.get_func_start(4) is port.get_func_end(4) is None
    assert port.get_sp_delta(0, 1) == -4 and port.get_sp_delta(4, 4) is None
    assert port.declared_stack_variable(0, -7) == (-7, -3)
    assert port.declared_stack_variable(4, -7) is None
    assert port.get_flowchart_blocks(0) == (BasicBlockInfo(0, 2, (2,), ()), BasicBlockInfo(2, 4, (), (0,)))
    assert not port.get_flowchart_blocks(4)


def test_address_based_functions_and_thunks_accept_zero(monkeypatch):
    def fill(info, ea):
        if not 0 <= ea < 4:
            return False
        info.start_ea, info.end_ea = 0, 4
        info.get_flags = lambda: 2
        return True

    port = _install(monkeypatch, funcs=dict(
        get_func_start=lambda ea: 0 if 0 <= ea < 4 else BAD,
        func_entry_info_t=NS, get_func_entry_info=fill,
        FUNC_THUNK=2, calc_thunk_function_target=lambda entry: (BAD, 0x100),
    ), frame=dict(get_func_spd=lambda start, ea: start - ea))
    assert port.get_func_start(1) == 0 and port.get_func_end(1) == 4
    assert port.get_func_start(4) is port.get_func_end(4) is None
    assert port.get_sp_delta(1, 2) == -2 and port.get_sp_delta(4, 5) is None
    assert port.thunk_target(0) == (None, 0x100)
    assert port.thunk_target(1) is port.thunk_target(8) is None


@pytest.mark.parametrize("offset, expected", [(8, (-7, -3)), (BAD, None)])
def test_address_based_frame_failure_is_conservative(monkeypatch, offset, expected):
    current = NS(get_function_frame=lambda ea: ea == 2, get_udt_details=lambda rows: True)
    port = _install(monkeypatch, funcs={}, frame=dict(frame_off_retaddr_ea=lambda ea: offset),
                    typeinf=dict(tinfo_t=lambda: current, udt_type_data_t=lambda: [_member()]))
    assert port.declared_stack_variable(2, -7) == expected
    assert port.declared_stack_variable(1, -7) is None


def test_address_graph_keeps_noncontiguous_edges_and_rejects_invalid_indices(monkeypatch):
    class Graph:
        destination = 1

        def __init__(self, title, start, low, high, flags):
            assert (start, low, high, flags) == (0, BAD, BAD, 0)

        def size(self):
            return 2

        def __getitem__(self, i):
            return NS(start_ea=i * 100, end_ea=i * 100 + 2)

        def nsucc(self, i):
            return 1 - i

        def npred(self, i):
            return i

        def succ(self, i, j):
            return self.destination

        def pred(self, i, j):
            return 0

    port = _install(monkeypatch, funcs=dict(get_func_start=lambda ea: 0 if ea == 1 else BAD),
                    gdl=dict(qflow_chart_ea_t=Graph))
    assert port.get_flowchart_blocks(1) == (BasicBlockInfo(0, 2, (100,), ()), BasicBlockInfo(100, 102, (), (0,)))
    assert not port.get_flowchart_blocks(2)
    Graph.destination = -1
    assert not port.get_flowchart_blocks(1)


def test_address_based_permissions_must_cover_the_entire_read(monkeypatch):
    def read(info, ea):
        info.get_perm = lambda: 4 if ea < 4 else 6
        info.start_ea, info.end_ea = (0, 4) if ea < 4 else (4, 8)
        return 0 <= ea < 8

    port = _install(monkeypatch, segment=dict(segment_info_t=NS, get_segment_info=read,
                                             SEGPERM_READ=4, SEGPERM_WRITE=2), bytes=dict(is_loaded=lambda ea: True))
    assert port.is_read_only(0, 4)
    assert not port.is_read_only(2, 4)
    assert not port.is_read_only(4, 1)
    assert not port.is_read_only(8, 1)

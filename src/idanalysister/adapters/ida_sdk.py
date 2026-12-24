"""Bridge address-based IDAPython interfaces and older object-based APIs.

Select the implementation before each read. A failed read is never retried
with a different API, so the adapter can surface missing information.
"""
from __future__ import annotations

from idanalysister.core.ida_types import BasicBlockInfo


def function_info(ea: int):
    import ida_funcs

    if hasattr(ida_funcs, "get_func_entry_info") and hasattr(ida_funcs, "func_entry_info_t"):
        entry = ida_funcs.func_entry_info_t()
        return entry if ida_funcs.get_func_entry_info(entry, ea) else None
    return ida_funcs.get_func(ea)


def segment_info(ea: int):
    import ida_segment

    if hasattr(ida_segment, "get_segment_info") and hasattr(ida_segment, "segment_info_t"):
        info = ida_segment.segment_info_t()
        return info if ida_segment.get_segment_info(info, ea) else None
    return ida_segment.getseg(ea)


def only_32_bit_code() -> bool:
    """Whether all code in a 64-bit database is 32-bit. A raw binary is
    opened as 64-bit code; shellcode of the other kind is then switched over
    one segment at a time."""
    import ida_segment
    import idautils

    found = False
    for ea in idautils.Segments():
        segment = segment_info(ea)
        if segment is None:
            return False
        if _attribute(segment, "type") in (ida_segment.SEG_CODE, ida_segment.SEG_NORM):
            if _attribute(segment, "bitness") != 1:
                return False
            found = True
    return found


def _attribute(info, name: str) -> int:
    getter = getattr(info, "get_" + name, None)
    return getter() if getter is not None else getattr(info, name)


def permissions(segment) -> int:
    if segment is None:
        return 0
    return segment.get_perm() if hasattr(segment, "get_perm") else segment.perm


def address_blocks(start: int) -> tuple[BasicBlockInfo, ...]:
    """Read the full function graph, including any noncontiguous chunks."""
    import ida_gdl
    import ida_idaapi

    graph = ida_gdl.qflow_chart_ea_t("", start, ida_idaapi.BADADDR, ida_idaapi.BADADDR, 0)
    bounds = [(graph[i].start_ea, graph[i].end_ea) for i in range(graph.size())]

    def neighbors(i, count, edge):
        addresses = set()
        for j in range(count(i)):
            index = edge(i, j)
            if not 0 <= index < len(bounds):
                raise ValueError("invalid flow chart edge")
            addresses.add(bounds[index][0])
        return tuple(sorted(addresses))

    return tuple(BasicBlockInfo(low, high, neighbors(i, graph.nsucc, graph.succ),
                                neighbors(i, graph.npred, graph.pred))
                 for i, (low, high) in enumerate(bounds))

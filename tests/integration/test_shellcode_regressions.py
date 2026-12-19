"""Flat shellcode at base 0: the one layout where mistaking `fs:[30h]` for
linear address 0x30 reads real (and wrong) bytes."""

import pytest

from idanalysister import CDECL, ParamExtractor
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Unknown

from .conftest import open_fixture

pytestmark = pytest.mark.requires_ida

TARGET = 0x40


@pytest.fixture(scope="module")
def shellcode():
    with open_fixture("shellcode32", "-pmetapc -b0"):
        import ida_auto
        import ida_funcs
        import ida_segment
        import ida_ua

        if hasattr(ida_segment, "set_segment_addressing") and hasattr(ida_segment, "get_first_segment_ea"):
            assert ida_segment.set_segment_addressing(ida_segment.get_first_segment_ea(), 1)
        else:
            ida_segment.set_segm_addressing(ida_segment.get_first_seg(), 1)
        for ea in (0, TARGET):
            ida_ua.create_insn(ea)
            ida_funcs.add_func(ea)
        ida_auto.auto_wait()
        yield


def test_peb_pointer_is_not_read_from_the_image(shellcode):
    report = ParamExtractor().extract_calls(TARGET, convention=CDECL, num_args=1)
    assert report.call_count == 1
    value = report.call_sites[0].argument(0).raw_value
    assert isinstance(value, Unknown) and value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE

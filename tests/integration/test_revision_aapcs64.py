"""AArch64 uses X8 for an indirect result independently of X0–X7."""

import pytest

from idanalysister import Concrete, ParamExtractor

from .conftest import function_ea, open_fixture, transfer_sites


@pytest.mark.requires_ida
def test_large_result_never_displaces_aapcs64_integer_arguments():
    with open_fixture("arguments_a64"), ParamExtractor() as extractor:
        import idc

        target = function_ea("ten_values")
        assert idc.parse_decls("struct output_record { int words[6]; };", 0) == 0
        assert idc.SetType(target, "struct output_record ten_values(int a, int b, int c, int d, "
                                   "int e, int f, int g, int h, int i, int j);")
        prototype = extractor.port.get_prototype(target)
        assert prototype.calling_convention == "aapcs64" and prototype.return_size == 0
        assert prototype.arg_count == 10
        assert [loc.reg for loc in prototype.arg_locations[:8]] == [
            extractor.port.register_by_name(f"x{i}") for i in range(8)
        ]
        assert [loc.stack_offset for loc in prototype.arg_locations[8:]] == [0, 8]
        site, = transfer_sites("pass_ten", "ten_values")
        args = extractor.extract_call(site).arguments
        assert [arg.raw_value for arg in args] == list(map(Concrete, (
            17, 23, 0x12345678, 40, 42, 44, 46, 48, 50, 52
        )))

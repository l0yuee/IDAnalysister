"""Use IDA local declarations and data bytes in a throwaway database only."""

import json
import struct

import pytest

from idanalysister import CDECL, ArgTypeSpec, Concrete, DataType, ParamExtractor, Unknown, ValueKind

from .conftest import open_fixture, symbol_ea, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def data():
    with open_fixture("callsites32"), ParamExtractor() as ex:
        import ida_bytes
        import idc

        definitions = """
            enum StateCode { NEGATIVE=-1, ZERO=0, READY=1, FINISHED=3 };
            struct Vec { short x; unsigned char y[3]; };
            struct Packet { struct Vec v; enum StateCode code; int *p; double real; };
            union Unsupported { int i; float f; };
            struct Bits { unsigned int a : 4; unsigned int b : 4; };
            struct Node { struct Node *next; int value; };
        """
        assert idc.parse_decls(definitions, 0) == 0
        start = symbol_ea("buf")
        payload = struct.pack("<h3B3xiIdI", -7, 1, 2, 3, -1, start + 24, 1.25, 42)
        ida_bytes.patch_bytes(start, payload)
        (site,) = transfer_sites("hx_offset", "target")
        yield ex, site, start


def test_named_type_with_padding_signed_enum_inline_array_and_pointer(data):
    ex, site, start = data
    declaration = ex.port.get_named_type("Packet")
    assert declaration.size == 24 and [f[1] for f in declaration.fields] == [0, 8, 12, 16]
    spec = ArgTypeSpec.typed(0, DataType.named("Packet"))
    arg = ex.extract_call(site, convention=CDECL, num_args=2, arg_types={0: spec}, trace=True).argument(0)
    assert arg.raw_value.value == start
    packet = arg.processed_value
    assert packet.kind is ValueKind.AGGREGATE
    assert packet.value["real"] == Concrete(1.25, ValueKind.FLOAT)
    assert packet.value["p"] == Concrete(42)
    assert packet.value["v"].value["x"] == Concrete(-7)
    assert packet.value["code"].value == "NEGATIVE"
    assert json.loads(arg.to_json())["processed_value"]["value"]["items"]["v"]["items"]["y"]["items"] == [
        1,
        2,
        3,
    ]
    assert "static_memory_snapshot" in arg.assumptions
    assert any(step.kind == "named_type" for step in arg.evidence)


@pytest.mark.parametrize("name", ["MissingDeclaration", "Unsupported", "Bits", "Node"])
def test_unknown_union_bitfields_and_recursion_are_conservative(data, name):
    ex, site, start = data
    spec = ArgTypeSpec.typed(0, DataType.named(name))
    arg = ex.extract_call(site, convention=CDECL, num_args=2, arg_types={0: spec}).argument(0)
    assert arg.raw_value.value == start
    assert isinstance(arg.processed_value, Unknown)

"""Scalar lanes, ABI volatility and 128-bit pairs on real IDA instructions."""

import json

import pytest

from idanalysister import Concrete, MemoryRef, ParamExtractor, Unknown
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.values import ValueKind

from .conftest import function_ea, open_fixture, symbol_ea, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("abi64"), ParamExtractor() as ex:
        import ida_typeinf

        for name, decl in (
            ("takes_fp64", "void __fastcall takes_fp64(float a, double b, int n);"),
            ("takes_large", "void __usercall takes_large(__int128 value@<rsi:rdi>);"),
        ):
            assert ida_typeinf.apply_cdecl(None, function_ea(name), decl)
        yield ex


def test_inferred_xmm_and_integer_registers(extractor):
    (ea,) = transfer_sites("fp_caller64", "takes_fp64")
    result = extractor.extract_call(ea, trace=True)
    assert [a.raw_value for a in result.arguments] == [
        MemoryRef(symbol_ea("onehalf"), Concrete(1.5, ValueKind.FLOAT)),
        MemoryRef(symbol_ea("half"), Concrete(-0.5, ValueKind.FLOAT)),
        Concrete(42),
    ]
    assert json.loads(result.to_json())["arguments"][1]["raw_value"]["value"]["kind"] == "FLOAT"
    assert result.argument(1).is_unique


@pytest.mark.parametrize(
    "caller, a,b",
    [("fp_bits64", 1.25, 3.25), ("fp_zero64", 0.0, 0.0), ("fp_vex64", 1.5, 0.0), ("fp_packed64", 1.5, -0.5)],
)
def test_bitwise_moves_zero_and_three_operand_scalar_moves(extractor, caller, a, b):
    (ea,) = transfer_sites(caller, "takes_fp64")
    result = extractor.extract_call(ea, num_args=2)
    for arg, expected in zip(result.arguments, (a, b), strict=True):
        raw = arg.raw_value
        assert (raw.value if isinstance(raw, MemoryRef) else raw) == Concrete(expected, ValueKind.FLOAT)


@pytest.mark.parametrize("caller", ["fp_clobber64", "fp_alias64", "fp_mask64", "fp_reset64"])
def test_call_mask_or_vector_write_cannot_reuse_xmm_contents(extractor, caller):
    (ea,) = transfer_sites(caller, "takes_fp64")
    assert isinstance(extractor.extract_call(ea).argument(0).raw_value, Unknown)


def test_xmm_store_into_a_stack_slot(extractor):
    (ea,) = transfer_sites("fp_stack64", "stack_arg")
    abi = ConventionBuilder().stack_offset(0, 0, size=8, floating=True).build()
    value = extractor.extract_call(ea, convention=abi, num_args=1).argument(0).raw_value
    assert value == MemoryRef(symbol_ea("half"), Concrete(-0.5, ValueKind.FLOAT))


def test_two_64bit_parts_and_json_precision(extractor):
    (ea,) = transfer_sites("large64", "takes_large")
    value = 0x0FEDCBA987654321123456789ABCDEF0
    arg = extractor.extract_call(ea).argument(0)
    assert arg.raw_value == Concrete(value)
    assert arg.to_dict()["raw_value"]["value"] == hex(value)

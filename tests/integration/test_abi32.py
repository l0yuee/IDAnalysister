"""Known single, split and mixed ABI layouts against a disposable x86 IDB."""

import pytest

from idanalysister import CDECL, Concrete, ParamExtractor, Unknown
from idanalysister.core.values import ValueKind

from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("abi32"), ParamExtractor() as ex:
        import ida_typeinf
        import idc

        idc.parse_decls("struct Pieces { int lo; int mid; int hi; };", 0)
        for name, decl in (
            ("pair32", "void __usercall pair32(__int64 value@<edx:eax>);"),
            ("mixed32", "void __usercall mixed32(__int64 value@<0:eax,4:^0.4>);"),
            ("scattered32", "void __usercall scattered32(struct Pieces value@<0:eax,4:edx,8:ecx>);"),
            ("stack_fp32", "void __cdecl stack_fp32(float v, double x);"),
        ):
            assert ida_typeinf.apply_cdecl(None, function_ea(name), decl)
        yield ex


@pytest.mark.parametrize(
    "caller, target, expected, offsets",
    [
        ("pair_caller32", "pair32", 0x7654321001234567, [0, 4]),
        ("mixed_caller32", "mixed32", 0x22334455AABBCCDD, [0, 4]),
        ("scattered_caller32", "scattered32", 1 | (2 << 32) | (3 << 64), [0, 4, 8]),
    ],
)
def test_ida_composite(extractor, caller, target, expected, offsets):
    (ea,) = transfer_sites(caller, target)
    arg = extractor.extract_call(ea, trace=True).argument(0)
    assert arg.raw_value == Concrete(expected)
    assert arg.is_unique and arg.candidates[0].value == arg.raw_value
    assert [step.detail for step in arg.evidence if step.kind == "fragment"] == [
        f"byte offset {n}" for n in offsets
    ]
    assert extractor.entry_layout(function_ea(target)) == (None,)


def test_register_pair_requires_both_halves(extractor):
    (ea,) = transfer_sites("missing_high32", "pair32")
    arg = extractor.extract_call(ea, trace=True).argument(0)
    assert isinstance(arg.raw_value, Unknown) and not arg.is_unique and not arg.candidates


def test_float_and_double_stack_arguments(extractor):
    (ea,) = transfer_sites("stack_caller32", "stack_fp32")
    args = extractor.extract_call(ea).arguments
    assert [a.raw_value for a in args] == [Concrete(1.5, ValueKind.FLOAT), Concrete(-2.5, ValueKind.FLOAT)]


def test_pop_sp_destination_adjusted_exactly_once(extractor):
    result = extractor.summarize_function(function_ea("pop32"), CDECL, 1)
    assert result.failure is None and result.modified_arguments == (0,)
    assert result.return_value.arg_index is None
    assert result.return_value.value == Concrete(5) or isinstance(result.return_value.value, Unknown)

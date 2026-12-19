"""Compare the two engines on a compiled, fixed-width FP declaration."""

import pytest

from idanalysister import Concrete, ParamExtractor, ValueKind
from idanalysister.adapters.hexrays_backend import available

from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = [pytest.mark.requires_ida, pytest.mark.requires_hexrays]


def test_microcode_float_constants_match_the_declared_lanes():
    with open_fixture("abi64"):
        import ida_typeinf

        if not available():
            pytest.skip("licensed x64 decompiler unavailable")
        assert ida_typeinf.apply_cdecl(
            None, function_ea("takes_fp64"), "void __fastcall takes_fp64(float a, double b, int n);"
        )
        (ea,) = transfer_sites("fp_caller64", "takes_fp64")
        with ParamExtractor(engine_mode="compare") as ex:
            result = ex.extract_call(ea)
            assert [arg.comparison.hexrays for arg in result.arguments] == [
                Concrete(1.5, ValueKind.FLOAT),
                Concrete(-0.5, ValueKind.FLOAT),
                Concrete(42),
            ]
            assert all(arg.comparison.status == "agreement" for arg in result.arguments)
            report = ex.extract_calls(function_ea("takes_fp64"))
            assert not report.cancelled
            match = next(site for site in report.call_sites if site.call_ea == ea)
            assert match.arguments == result.arguments

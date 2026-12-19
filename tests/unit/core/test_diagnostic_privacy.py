"""Extension values must not be formatted indirectly through Unknown.detail."""

import json

import pytest

from idanalysister import FASTCALL, Concrete, MemoryRef, ParamExtractor, Symbolic, UnknownReason
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.merge import join
from idanalysister.core.values import MutatedRegion
from idanalysister.locators.base import Locator, LocatorOutcome

from ..conftest import ECX, blocks, insn, reg


@pytest.mark.parametrize("trace", [False, True])
def test_locator_payload_never_becomes_a_diagnostic_string(port, trace):
    calls = []

    class Private:
        def __repr__(self):
            calls.append(1)
            return "private-test-marker"

    class CustomLocator(Locator):
        def matches(self, instr):
            return instr.mnem == "custom"

        def extract(self, instr, dest_operand, ctx):
            return LocatorOutcome.resolved(Concrete(Private()))

    port.set_function(0x100, 0x107, blocks((0x100, 0x107)))
    port.add_instructions(
        [
            insn(0x100, "custom", 2, [reg(0, ECX)]),
            insn(0x102, "call", 5, [Operand(OperandKind.NEAR, 0, addr=0x200)], written=(False,)),
        ]
    )
    extractor = ParamExtractor(port=port)
    extractor.registry.register(CustomLocator())
    result = extractor.extract_call(0x102, convention=FASTCALL, num_args=1, trace=trace)
    assert result.argument(0).raw_value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    report = extractor.extract_calls(0x200, FASTCALL, 1, trace=trace)
    assert report.call_sites == (result,)
    text = report.to_json()
    assert "private-test-marker" not in text and not calls
    assert json.loads(text)["call_sites"][0]["arguments"][0]["raw_value"]["detail"]


def test_join_never_formats_objects_or_subclasses_from_extensions():
    class Unprintable:
        def __repr__(self):
            pytest.fail("diagnostics attempted to display an extension payload")

        __str__ = __repr__

        def __format__(self, spec):
            return self.__repr__()

    class PrivateNumber(Unprintable, int):
        pass

    class PrivateString(Unprintable, str):
        pass

    secret = Concrete(Unprintable())
    for left, right in [
        (secret, Concrete(1)),
        (secret, Symbolic("arg1")),
        (MemoryRef(1, secret), Concrete(2)),
        (Concrete(PrivateNumber(3)), Concrete(4)),
        (MemoryRef(PrivateNumber(3), secret), MemoryRef(4, secret)),
        (Symbolic(PrivateString("a")), Symbolic("b")),
        (MutatedRegion(PrivateString("a")), MutatedRegion("b")),
        (Concrete(1 << 20000), Concrete(0)),
    ]:
        result = join(left, right)
        assert result.reason in (UnknownReason.DIVERGENT_PATHS, UnknownReason.DIVERGENT_SYMBOLIC)
        assert result.detail


def test_ordinary_branch_differences_are_still_readable():
    assert join(Concrete(1), Concrete(2)).detail == "1 vs 2"
    assert join(Concrete(1.5), Concrete(0)).detail == "1.5 vs 0"
    assert join(MemoryRef(16, Concrete(1)), MemoryRef(32, Concrete(2))).detail == "0x10 vs 0x20"
    assert join(Symbolic("arg0"), Symbolic("arg1")).detail == "'arg0' vs 'arg1'"

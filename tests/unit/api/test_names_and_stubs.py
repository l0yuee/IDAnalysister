"""Functions given by name, calls that go through a jump stub, and answers of
the decompiler matched by where an argument is."""

import pytest

from idanalysister import CDECL, FASTCALL, Concrete, ConventionError, ParamExtractor, Symbolic
from idanalysister.adapters.hexrays_backend import CallArguments
from idanalysister.api.batch import BatchTarget
from idanalysister.core.bitslice import int_of
from idanalysister.core.ida_types import FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.errors import WrongThreadError

from ..conftest import ECX, blocks, imm, insn, reg

CALLER, TARGET, STUB, OUTER_STUB = 0x401000, 0x402000, 0x403000, 0x404000
SITE = CALLER + 4


def near(number, target):
    return Operand(kind=OperandKind.NEAR, number=number, addr=target)


@pytest.fixture
def named(port, monkeypatch):
    """`caller` passes 7 in ecx to `target`, through two stubs."""
    names = {"target": TARGET, "caller": CALLER, "stub": STUB}
    monkeypatch.setattr(port, "address_of_name", names.get, raising=False)
    monkeypatch.setattr(port, "names_like", lambda name: ("target",) if name == "tarqet" else (), raising=False)
    stubs = {TARGET: (STUB,), STUB: (OUTER_STUB,)}
    monkeypatch.setattr(port, "stubs_of", lambda ea: stubs.get(ea, ()), raising=False)
    port.add_instructions([
        insn(CALLER, "mov", 4, [reg(0, ECX), imm(1, 7)]),
        insn(SITE, "call", 4, [near(0, OUTER_STUB)], written=(False,)),
        insn(STUB, "jmp", 4, [near(0, TARGET)], written=(False,)),
        insn(OUTER_STUB, "jmp", 4, [near(0, STUB)], written=(False,)),
    ])
    port.set_function(CALLER, CALLER + 8, blocks=blocks((CALLER, CALLER + 8)))
    for start in (STUB, OUTER_STUB, TARGET):
        port.set_function(start, start + 4, blocks=blocks((start, start + 4)))
    with ParamExtractor(port=port) as extractor:
        yield extractor


def test_calls_through_stubs_are_calls_of_the_function(named):
    [site] = named.extract_calls(TARGET, FASTCALL, 1).call_sites
    assert site.call_ea == SITE and int_of(site.arguments[0].raw_value) == 7
    assert named.extract_call(SITE, TARGET, FASTCALL, 1) == site
    [batch] = named.extract_batch(["target", BatchTarget(STUB, FASTCALL, 1)], "fastcall", 1).reports[:1]
    assert batch.call_sites == (site,)
    with pytest.raises(ValueError, match="conflicts"):
        named.extract_call(SITE, CALLER, FASTCALL, 1)


def test_stub_nobody_calls_is_still_listed(named, port, monkeypatch):
    monkeypatch.setattr(port, "stubs_of", lambda ea: (STUB,) if ea == TARGET else ())
    port.set_function(OUTER_STUB, OUTER_STUB)  # its jump belongs to nothing
    port.add_instruction(insn(OUTER_STUB, "nop", 4, []))
    assert [site.call_ea for site in named.extract_calls(TARGET, FASTCALL, 1).call_sites] == [STUB]


def test_functions_and_conventions_by_name(named):
    assert named.extract_calls("target", "fastcall", 1) == named.extract_calls(TARGET, FASTCALL, 1)
    assert named.extract_call(SITE, "target", "fastcall", 1).func_ea == TARGET
    assert named.entry_layout("caller", "fastcall", 1) == named.entry_layout(CALLER, FASTCALL, 1)
    assert named.resolve_argument_at("caller", 0, CALLER, "fastcall", 1) == Symbolic("arg0")
    assert named.track_argument("caller", 0, CALLER, "fastcall", 1).value == Symbolic("arg0")


def test_mistakes_say_what_to_change(named):
    with pytest.raises(ValueError, match="'tarqet'.*did you mean target"):
        named.extract_calls("tarqet", CDECL, 1)
    with pytest.raises(ConventionError, match="fastcal'; available: .*fastcall"):
        named.extract_calls("target", "fastcal", 1)


def test_prototype_without_arguments_still_names_the_convention(named, port):
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (), False, 0))
    [site] = named.extract_calls(TARGET, num_args=1).call_sites
    assert int_of(site.arguments[0].raw_value) == 7


def test_decompiler_answers_are_matched_by_place(named, monkeypatch):
    # The decompiler has `this` in ecx first; the convention in use hasn't.
    answers = CallArguments({0: Concrete(1)}, {("register", ECX): (4, Concrete(1)), ("stack", 4): (4, Concrete(9)),
                                               ("stack", 0): (8, Concrete(5))})
    monkeypatch.setattr(named, "_hexrays", type("Backend", (), {"resolve_call_args": lambda *_: answers})())
    slots = CDECL.slots(2, named.port)
    found, _status = named._try_hexrays(SITE, 2, slots)
    assert found == {1: Concrete(9)}  # and argument 0 is not one of 8 bytes
    assert named._try_hexrays(SITE, 2, FASTCALL.slots(1, named.port))[0] == {0: Concrete(1)}


def test_wrong_thread_is_not_an_empty_result():
    from idanalysister.adapters.ida_port_impl import _safe

    @_safe(default=())
    def lookup(message):
        raise RuntimeError(message)

    assert lookup("something else") == ()
    with pytest.raises(WrongThreadError, match="execute_sync"):
        lookup("Function can be called from the main thread only")

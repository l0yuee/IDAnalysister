"""Independent regressions at the instruction, route and discovery boundaries."""

import pytest

from idanalysister import FASTCALL, MS_X64, Concrete, FunctionSpec, MemoryRequest, ParamExtractor, ReturnPolicy
from idanalysister.adapters.aarch64 import decode_operand
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import EAX, ECX, EDI, ESP, blocks, imm, insn, mem_direct, reg
from .test_aarch64_adapter import _operand, sdk as sdk
from .test_discovery import assign, indirect, leaves
from .test_return_substitution import LEAF, SINK, extract, mov, ret
from .test_return_transport import function, transfer


@pytest.mark.parametrize("word", [0xF8625820, 0xF862D820])
def test_arm_extended_index_cannot_become_a_full_x_register(request, word):
    from idanalysister.core.aarch64_model import index_value

    # With X1=0x8000 and X2=0x100000001 both W2 extensions select
    # 0x8008. A plain X2 << 3 would select 0x800008008, another slot.
    adapter = request.getfixturevalue("sdk")
    x0, x1 = _operand(1, adapter.mapping["x0"]), _operand(3, adapter.mapping["x1"])
    decoded = adapter.decode("LDR", word, x0, x1).operand(1)
    assert decoded.index_reg == adapter.mapping["x2"] and decoded.scale == 8
    assert decoded.extension == ("uxtw" if word == 0xF8625820 else "sxtw")
    assert 0x8000 + decoded.scale * index_value(decoded, 0x100000001) == 0x8008
    ordinary = decode_operand(x1, 1, adapter.mapping, 0xF8627820)
    assert ordinary.index_reg == adapter.mapping["x2"] and ordinary.scale == 8
    assert 0x8000 + ordinary.scale * index_value(ordinary, 0x100000001) == 0x800008008


@pytest.mark.parametrize("form", ["push", "stosd", "rep_stos", "bts", "btr", "btc", "maskmovdqu"])
def test_implicit_store_cannot_validate_stale_readonly_pointer(port, form):
    leaves(port, 0x200, 0x300)
    port.set_pointer_table(0x800, [0x200])
    code = [assign(0x100, EDI, 0x800), assign(0x101, EAX, 0x300)]
    if form == "push":
        code += [assign(0x102, ESP, 0x804),
                 insn(0x103, "push", 1, [reg(0, EAX)], written=(False,), implicit_reg_writes=(ESP,))]
    elif form in ("stosd", "rep_stos"):
        code += [assign(0x102, ECX, 1),
                 insn(0x103, "stos" if form == "rep_stos" else "stosd", 1, [],
                      is_repeated=form == "rep_stos", implicit_reg_writes=(EDI, ECX))]
    elif form == "maskmovdqu":
        code += [insn(0x103, form, 1, [reg(0, 100, 16), reg(1, 101, 16)], written=(False, False))]
    else:
        # Bit 32 from the preceding dword can modify the pointer's first byte.
        code += [assign(0x102, ECX, 32),
                 insn(0x103, form, 1, [mem_direct(0, 0x7fc), reg(1, ECX)], read=(True, True))]
    function(port, *code, indirect(0x104, mem_direct(0, 0x800)))
    site = ParamExtractor(port).discover_call(0x104)
    assert not site.targets and not site.is_unique and site.unresolved


def test_register_only_bit_operation_preserves_unrelated_pointer(port):
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200])
    function(port, insn(0x100, "bts", 1, [reg(0, EAX), reg(1, ECX)], read=(True, True)),
             indirect(0x101, mem_direct(0, 0x800)))
    site = ParamExtractor(port).discover_call(0x101)
    assert site.is_unique and site.targets[0].func_ea == 0x200


@pytest.mark.parametrize("missing", ["taken", "fallthrough"])
def test_omitted_conditional_successor_cannot_prove_argument_or_target(port, missing):
    leaves(port, 0x200, 0x300)
    # The remaining edges agree in both predecessor and successor lists.
    # The instruction still has two successors, either of which can reach the call.
    edges = (0x103,) if missing == "taken" else (0x120,)
    continuation = (0x120,) if missing == "taken" else ()
    port.set_function(0x100, 0x130, blocks((0x100, 0x103, *edges), (0x103, 0x120, *continuation), (0x120, 0x130)))
    port.add_instructions([
        assign(0x100, ECX, 0x200),
        insn(0x101, "test", 1, [reg(0, EAX), reg(1, EAX)], written=(False, False)),
        insn(0x102, "jz", 1, [Operand(OperandKind.NEAR, 0, addr=0x120)], written=(False,)),
        assign(0x103, ECX, 0x300),
        indirect(0x120, reg(0, ECX)),
    ])
    ex = ParamExtractor(port)
    paths = ex.extract_paths(0x120, 0x200, FASTCALL, 1)
    assert not paths.is_unique and not paths.complete
    site = ex.discover_call(0x120)
    assert not site.is_unique and not site.complete


@pytest.mark.parametrize("destination", ["register", "memory"])
@pytest.mark.parametrize(("size", "expected"), [(4, 0xFFFFFFFF80000000), (8, 0x80000000)])
def test_x86_mov64_immediate_consistency_across_paths_and_memory(port64, destination, size, expected):
    # C7 /0 encodes an imm32, while B8+rd can carry an entire imm64.
    immediate = imm(1, 0x80000000, size)
    if destination == "register":
        first = insn(0x100, "mov", 1, [reg(0, ECX, 8), immediate])
        second = insn(0x101, "mov", 1, [mem_direct(0, 0x2000, 8), reg(1, ECX, 8)])
    else:
        first = insn(0x100, "mov", 1, [mem_direct(0, 0x2000, 8), immediate])
        second = insn(0x101, "mov", 1, [reg(0, ECX, 8), mem_direct(1, 0x2000, 8)])
    function(port64, first, second, transfer(0x102, SINK))
    with ParamExtractor(port64) as ex:
        arg = extract(ex, ea=0x102, convention=MS_X64)
        assert arg.raw_value == Concrete(expected)
        group, = ex.extract_paths(0x102, convention=MS_X64, num_args=1).combinations
        assert group.values == (Concrete(expected),)
        content = ex.trace_memory(0x102, MemoryRequest.absolute(0x2000, 8))
        assert content.value.value == expected.to_bytes(8, "little")


def test_x86_mov64_return_substitution_checks_immediate_width(port64):
    function(port64, transfer(0x10, LEAF), mov(0x11, ECX, EAX, 8), transfer(0x12, SINK), ret(0x13))
    function(port64, insn(LEAF, "mov", 1, [reg(0, EAX, 8), imm(1, 0x80000000, 4)]), ret(LEAF + 1))
    policy = ReturnPolicy({LEAF: FunctionSpec(MS_X64, 0, 8)})
    with ParamExtractor(port64, return_policy=policy) as ex:
        expected = Concrete(0xFFFFFFFF80000000)
        assert policy.explain(ex, 0x10).value == expected
        assert extract(ex, ea=0x12, convention=MS_X64).raw_value == expected

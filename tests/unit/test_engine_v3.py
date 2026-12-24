"""A fresh call with correlated objects, constant leaves and masked arguments."""

import json
from dataclasses import replace

import pytest

from idanalysister import FASTCALL, Concrete, FunctionSpec, MemoryRequest, ParamExtractor, Unknown
from idanalysister.joint import inspect_call

from .conftest import EAX, EBX, ECX, EDX, blocks, imm, insn, mem_direct, reg
from .test_joint_paths import CALL, TARGET, branch, linear, mov, numbers, pair
from .test_return_substitution import LEAF, SPEC, caller, function, leaf, materialize, ret


def inspect(port, **kw):
    with ParamExtractor(port) as ex:
        result = inspect_call(ex, CALL, convention=FASTCALL, num_args=2, **kw)
    assert json.loads(json.dumps(result, allow_nan=False)) == result
    return result


def test_correlated_pointer_count_and_object(port):
    pair(port)
    port.set_memory(0x3000, b"ABCD")
    port.set_memory(0x4000, b"abcdefgh")
    request = MemoryRequest.argument(0, length_from_arg=1)
    result = inspect(port, request=request)
    assert result["complete"] and result["evidence_complete"]
    assert not result["verified"] and not result["is_unique"]
    assert [(r["memory"]["location"]["offset"], r["memory"]["size"],
             r["memory"]["spans"][0]["data_hex"]) for r in result["paths"]] == [
        ("0x3000", 4, b"ABCD".hex()), ("0x4000", 8, b"abcdefgh".hex())
    ]
    assert all(not r["verified"] for r in result["paths"])
    port.add_instruction(mov(0x100, EAX, 0))
    result = inspect(port, request=request)
    assert result["verified"] and result["is_unique"] and len(result["excluded"]) == 1


@pytest.mark.parametrize("case", [dict(max_steps=0), dict(max_paths=1), dict(cancelled=lambda: True),
                                  dict(max_bytes=2, request=MemoryRequest.argument(0, 4))])
def test_partial_results_are_never_unique(port, case):
    pair(port, same=True)
    result = inspect(port, **case)
    assert not result["complete"] and not result["is_unique"] and result["truncated"]


def test_direct_helper_in_one_path_and_local_field_overwrite(port):
    pair(port)
    leaf(port)
    port.set_memory(0x3000, b"ABCD")
    port.set_memory(0x4000, b"abcdefgh")
    port.add_instructions([
        mov(0x120, ECX, 3), mov(0x121, EDX, 5), branch(0x122, "call", LEAF),
        insn(0x123, "mov", 1, [reg(0, EDX), reg(1, EAX)]), mov(0x124, ECX, 0x4000),
        insn(0x125, "mov", 1, [mem_direct(0, 0x4002, 1), imm(1, 0x42, 1)]),
    ])
    req = MemoryRequest.argument(0, length_from_arg=1)
    result = inspect(port, request=req, signatures={LEAF: SPEC})
    first, second = result["paths"]
    assert not first["returns"] and second["returns"][0]["used_by"] == [1]
    assert [r["memory"]["size"] for r in result["paths"]] == [4, 8]
    assert second["memory"]["spans"][1]["ea"] == "0x125"
    assert second["memory"]["spans"][1]["data_hex"] == "42"
    assert second["raw_values"] != second["values"] and result["evidence_complete"]
    unresolved = inspect(port, request=req)
    assert not unresolved["evidence_complete"] and unresolved["paths"][1]["memory"] is None


@pytest.mark.parametrize("width", (1, 2, 4))
def test_helper_cannot_implicitly_widen_a_return_into_a_pointer(port, width):
    caller(port, a=0x12345678, b=0)
    function(port, materialize(LEAF, EAX, 0x12345678), ret(LEAF + 1))
    port.set_memory(0x12345678, b"Y")
    port.set_memory(0x78, b"N")
    port.set_memory(0x5678, b"N")
    with ParamExtractor(port) as ex:
        report = inspect_call(ex, 0x14, convention=FASTCALL, num_args=1,
                              signatures={LEAF: FunctionSpec(FASTCALL, 2, width)},
                              request=MemoryRequest.argument(0, 1))
    row, = report["paths"]
    assert report["evidence_complete"] is (width == 4)
    if width == 4:
        assert row["memory"]["spans"][0]["data_hex"] == "59"
    else:
        assert row["raw_values"] == row["values"]
        assert not row["memory"] or row["memory"]["location"] is None


def test_signature_or_unknown(port):
    caller(port)
    leaf(port)
    with ParamExtractor(port) as ex:
        raw = inspect_call(ex, 0x14, convention=FASTCALL, num_args=1)
        assert not raw["evidence_complete"] and raw["complete"]
        joint = inspect_call(ex, 0x14, convention=FASTCALL, num_args=1, signatures={LEAF: SPEC})
        assert joint["is_unique"] and joint["paths"][0]["returns"][0]["used_by"] == [0]
        weak = inspect_call(ex, 0x14, convention=FASTCALL, num_args=1,
                            signatures={LEAF: FunctionSpec(FASTCALL, 2)})
        assert not weak["evidence_complete"] and weak["paths"][0]["returns"][0]["failure"]


def test_indirect_target_and_arguments_share_one_route(port):
    pair(port)
    for ea, target in ((0x112, TARGET), (0x122, TARGET + 10)):
        port.add_instruction(mov(ea, EAX, target))
        port.set_function(target, target + 1, blocks((target, target + 1)))
        port.add_instruction(insn(target, "ret", 1, []))
    port.add_instruction(insn(CALL, "call", 1, [reg(0, EAX)], written=(False,)))
    result = inspect(port, request=MemoryRequest.argument(0, length_from_arg=1))
    assert {(r["target"], r["memory"]["size"]) for r in result["paths"]} == {("0x500", 4), ("0x50a", 8)}
    assert all(r["target_evidence"] for r in result["paths"])


@pytest.mark.parametrize("mask,base", [(4, 8), (2, 1), (1 << 23, 31)])
def test_shift_invert_and_mask_alternatives(port, mask, base):
    linear(port, [
        insn(0x101, "shr", 1, [reg(0, ECX), imm(1, 1)], read=(True, True)),
        insn(0x102, "not", 1, [reg(0, ECX)], read=(True,)),
        insn(0x103, "and", 1, [reg(0, ECX), imm(1, mask)], read=(True, True)),
        insn(0x104, "or", 1, [reg(0, ECX), imm(1, base)], read=(True, True)),
        insn(0x105, "mov", 1, [reg(0, EDX), reg(1, ECX)]),
    ])
    with ParamExtractor(port) as ex:
        a = ex.extract_call(CALL, convention=FASTCALL, num_args=2, trace=True).argument(0)
        assert isinstance(a.raw_value, Unknown)
        assert {c.value.value for c in a.candidates} == {base, base | mask}
        paths = ex.extract_paths(CALL, convention=FASTCALL, num_args=2)
        assert numbers(paths) == {(base, base), (base | mask, base | mask)}
        assert not any(p.verified for g in paths.combinations for p in g.paths)
    port.add_instruction(mov(0x100, ECX, mask * 2))
    with ParamExtractor(port) as ex:
        assert numbers(ex.extract_paths(CALL, convention=FASTCALL, num_args=2)) == {(base, base)}


@pytest.mark.parametrize("output", [EAX, EDX, "malformed", "nested", "implicit", "partial"])
def test_constant_leaf_preserves_only_untouched_volatile_registers(port, output):
    linear(port, [mov(0x101, EDX, 77), branch(0x102, "call", LEAF), mov(0x103, ECX, 33)])
    port.set_function(LEAF, LEAF + 2, blocks((LEAF, LEAF + 2)))
    body = mov(LEAF, EDX if output == EDX else EAX, 12)
    if output == "partial":
        body = insn(LEAF, "mov", 1, [reg(0, EDX, 2), imm(1, 12, 2)])
    elif output == "nested":
        body = branch(LEAF, "call", 0x999)
    elif output == "implicit":
        body = replace(body, implicit_reg_writes=(EDX,))
    port.add_instruction(body)
    if output != "malformed":
        port.add_instruction(insn(LEAF + 1, "retn", 1, []))
    with ParamExtractor(port) as ex:
        result = ex.extract_call(CALL, convention=FASTCALL, num_args=2, trace=True)
        if output == EAX:
            assert result.argument(1).raw_value == Concrete(77)
        else:
            assert not result.argument(1).raw_value.is_known


@pytest.mark.parametrize("width", (1, 4))
def test_leaf_explicitly_clobbers_a_normally_saved_register(port, width):
    linear(port, [mov(0x101, EBX, 1), branch(0x102, "call", LEAF),
                  insn(0x103, "mov", 1, [reg(0, ECX), reg(1, EBX)])])
    function(port, insn(LEAF, "mov", 1, [reg(0, EBX, width), imm(1, 99, width)]),
             materialize(LEAF + 1, EAX, 9), ret(LEAF + 2))
    with ParamExtractor(port) as ex:
        arg = ex.extract_call(CALL, convention=FASTCALL, num_args=1).argument(0)
        assert isinstance(arg.raw_value, Unknown)
        joint = inspect_call(ex, CALL, convention=FASTCALL, num_args=1, signatures={LEAF: SPEC},
                             request=MemoryRequest.argument(0, 1))
        assert not joint["evidence_complete"]
        assert not joint["paths"][0]["memory"] or not joint["paths"][0]["memory"]["location"]


def test_constant_leaf_proof_charges_each_definition_to_the_callers_budget(port):
    linear(port, [mov(0x101, EDX, 77), branch(0x102, "call", LEAF), mov(0x103, ECX, 33)])
    function(port, *(materialize(LEAF + i, EAX, i) for i in range(8)), ret(LEAF + 8))
    with ParamExtractor(port, max_steps=7) as ex:
        result = ex.extract_call(CALL, convention=FASTCALL, num_args=2)
        assert result.argument(1).raw_value.reason.name == "BUDGET_EXCEEDED"

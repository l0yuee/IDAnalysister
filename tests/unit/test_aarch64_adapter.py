"""ARM processor boundary tests with a tiny in-memory SDK stub."""

import sys
from types import SimpleNamespace as NS

import pytest

from idanalysister.adapters import aarch64
from idanalysister.adapters.ida_port_impl import IdaPortImpl
from idanalysister.core.insn_model import OperandKind


def _operand(kind, reg=0, size=8, *, value=0, addr=0):
    return NS(type=kind, dtype=size, reg=reg, value=value, addr=addr)


@pytest.fixture
def sdk(monkeypatch):
    """Use nonzero GPR numbers to catch assumptions about processor IDs."""
    mapping = {name: i + 129 for i, name in enumerate([*(f"x{n}" for n in range(31)), "xzr", "sp"])}
    model = NS(mapping=mapping, processor="ARM", bits=64, big=False)
    ida = NS(
        inf_get_procname=lambda: model.processor,
        inf_is_64bit=lambda: model.bits == 64,
        inf_is_be=lambda: model.big,
    )
    idp = NS(
        CF_CALL=2, CF_JUMP=0x4000, CF_STOP=1, PLFM_386=1, ph_get_id=lambda: 0,
        str2reg=lambda name: mapping.get(name.lower(), -1),
        **{f"CF_CHG{i}": 1 << (i + 1) for i in range(1, 9)},
        **{f"CF_USE{i}": 1 << (i + 9) for i in range(1, 9)},
    )
    ua = NS(
        o_void=0, o_reg=1, o_mem=2, o_phrase=3, o_displ=4, o_imm=5, o_far=6, o_near=7,
        get_dtype_size=lambda dtype: dtype, insn_t=lambda: model.insn, decode_insn=lambda insn, ea: insn.size,
    )
    for name, obj in (
        ("ida_ida", ida), ("ida_idp", idp), ("ida_ua", ua), ("ida_bytes", NS(get_dword=lambda ea: model.word)),
    ):
        monkeypatch.setitem(sys.modules, name, obj)
    model.port = IdaPortImpl()

    def decode(mnem, word, *ops, flags=4, aux=0, length=4):
        model.word = word
        model.insn = NS(
            ea=0x1000, size=length, itype=10, auxpref=aux, get_canon_mnem=lambda: mnem,
            get_canon_feature=lambda: flags, ops=list(ops) + [_operand(ua.o_void)] * (8 - len(ops)),
        )
        return model.port.decode_at(0x1000)

    model.decode = decode
    return model


def test_processor_aliases_and_database_switch(sdk):
    port = sdk.port
    assert port.architecture() == "aarch64" and port.default_convention() == "aapcs64"
    assert port.register_by_name("W0") == port.return_value_reg() == sdk.mapping["x0"]
    assert port.register_size_by_name("W0") == 4 and port.register_size_by_name("X0") == 8
    assert port.register_view(sdk.mapping["x0"], 4).write_defines_parent
    assert port.stack_pointer_reg() == sdk.mapping["sp"] != port.register_by_name("xzr")
    assert port.frame_pointer_reg() == sdk.mapping["x29"]
    assert port.call_clobbered_registers() == {sdk.mapping[f"x{i}"] for i in (*range(19), 30)}
    assert port.register_by_name("rax") is None
    first = port.register_by_name("x0")
    sdk.mapping["x0"] = 400
    assert port.register_by_name("x0") == first
    port.clear_cached_metadata()
    assert port.register_by_name("x0") == 400
    assert port.register_view(first) is None


@pytest.mark.parametrize(("processor", "bits", "big"), [("ARM", 64, True), ("ARM", 32, False), ("other", 64, False)])
def test_unsupported_processor_fails_closed(sdk, processor, bits, big):
    assert sdk.port.architecture() == "aarch64"
    sdk.processor, sdk.bits, sdk.big = processor, bits, big
    sdk.port.clear_cached_metadata()
    assert sdk.port.architecture() == "unknown"
    assert sdk.port.default_convention() is None
    assert sdk.decode("BL", 0x94000001, _operand(7, addr=4)) is None


@pytest.mark.parametrize(("word", "length", "expected"), [
    (0x14000004, 4, "jmp"), (0x17FFFFFE, 4, "jmp"), (0x54000000, 4, "b.cond"), (0x14000004, 8, "b.cond"),
])
def test_conditional_branch_with_canonical_b_is_never_a_tail_call(sdk, word, length, expected):
    branch = sdk.decode("B", word, _operand(7, addr=0x1010), length=length)
    assert branch.mnem == expected and branch.is_control_transfer
    assert not branch.is_written(0) and not branch.is_call


@pytest.mark.parametrize("op", ["BL", "BLR", "BLRAA", "BLRAB", "BLRAAZ", "BLRABZ"])
def test_link_writes_preserved_without_an_explicit_destination(sdk, op):
    target = _operand(7, addr=0x1010) if op == "BL" else _operand(1, sdk.mapping["x9"])
    branch = sdk.decode(op, 0, target, flags=0)
    assert branch.is_call and branch.native_mnem == op.lower()
    assert branch.is_read(0) and not branch.is_written(0)
    assert branch.implicit_reg_writes == (sdk.mapping["x30"],)


def test_recover_encoded_movk_shift_and_add_immediate_shift(sdk):
    x0, x1 = _operand(1, sdk.mapping["x0"]), _operand(1, sdk.mapping["x1"])
    literal = _operand(5, value=0x42)
    movk = sdk.decode("MOVK", 0xF2800000 | (1 << 21) | (0x42 << 5), x0, literal)
    assert movk.is_read(0) and movk.is_written(0)
    assert [op.imm_value for op in movk.operands[1:]] == [0x42, 16]
    add = sdk.decode("ADD", 0x91400820, x0, x1, _operand(5, value=2))
    assert add.mnem == "add" and add.operand(2).imm_value == 8192
    macro = sdk.decode("MOV", 0, x0, _operand(5, value=0x12345678), length=8)
    assert macro.size == 8 and macro.operand(1).imm_value == 0x12345678


@pytest.mark.parametrize("word", [0x8B010800, 0x8B214000])
def test_shifted_or_extended_register_cannot_be_treated_as_unmodified(sdk, word):
    x0, x1 = _operand(1, sdk.mapping["x0"]), _operand(1, sdk.mapping["x1"])
    add = sdk.decode("ADD", word, x0, x0, x1)
    assert add.mnem == "opaque_add" and add.is_written(0)
    assert sdk.decode("ADD", 0x8B010000, x0, x0, x1).mnem == "add"


def test_pair_offsets_relative_to_before_address_and_implicit_sp_write(sdk):
    fp, lr, sp = sdk.mapping["x29"], sdk.mapping["x30"], sdk.mapping["sp"]
    regs = (_operand(1, fp), _operand(1, lr))
    store = sdk.decode("STP", 0xA9BE7BFD, *regs, _operand(4, sp, addr=(1 << 64) - 32), aux=0x20)
    assert store.writeback == -32 and store.implicit_reg_writes == (sp,)
    assert [op.disp for op in store.operands[2:]] == [-32, -24]
    assert store.operand_written == (False, False, True, True)
    load = sdk.decode("LDP", 0xA8C27BFD, *regs, _operand(4, sp, addr=32), aux=0x80)
    assert load.writeback == 32 and load.implicit_reg_writes == (sp,)
    assert [op.disp for op in load.operands[2:]] == [0, 8]
    assert load.operand_written == (True, True, False, False)


def test_register_offset_requires_a_real_encoded_index(sdk):
    x0, x1 = _operand(1, sdk.mapping["x0"]), _operand(3, sdk.mapping["x1"])
    load = sdk.decode("LDR", 0xF8627800, x0, x1)
    assert load.operand(1).index_reg == sdk.mapping["x2"] and load.operand(1).scale == 8
    assert sdk.decode("LDR", 0, x0, x1) is None
    assert sdk.decode("STR", 0, x0, _operand(12)) is None


def test_writeback_base_and_duplicate_pair_destinations_remain_opaque(sdk):
    base = sdk.mapping["x0"]
    reg, mem = _operand(1, base), _operand(4, base, addr=8)
    hazard = sdk.decode("LDR", 0, reg, mem, aux=0x20)
    assert hazard.mnem == "opaque_ldr" and hazard.implicit_reg_writes == (base,)
    pair = sdk.decode("LDP", 0, reg, reg, mem)
    assert pair.mnem == "opaque_ldp" and pair.is_written(1)
    invalid = sdk.decode("STR", 0, reg, mem, aux=0xA0)
    assert invalid.mnem == "opaque_str" and invalid.is_repeated and invalid.is_written(1)


@pytest.mark.parametrize(("op", "result"), [("CASA", 0), ("SWP", 1), ("LDADDAL", 1), ("LDCLRH", 1)])
def test_atomic_invalidates_memory_and_result(sdk, op, result):
    first, second = _operand(1, sdk.mapping["x0"]), _operand(1, sdk.mapping["x1"])
    instr = sdk.decode(op, 0, first, second, _operand(4, sdk.mapping["sp"]), flags=0)
    assert instr.mnem == "opaque_" + op.lower() and instr.is_repeated
    assert instr.is_written(2) and instr.is_written(result) and not instr.is_written(1 - result)


def test_implicit_pac_and_exception_writes(sdk):
    assert sdk.decode("PACIASP", 0).implicit_reg_writes == (sdk.mapping["x30"],)
    assert sdk.decode("AUTIA1716", 0).implicit_reg_writes == (sdk.mapping["x17"],)
    trap = sdk.decode("SVC", 0, _operand(5, value=0))
    assert trap.is_control_transfer and set(trap.implicit_reg_writes) == sdk.port.call_clobbered_registers()


def test_discarded_writes_to_zero_and_unsupported_shapes(sdk):
    x0, w0 = _operand(1, sdk.mapping["x0"]), _operand(1, sdk.mapping["x0"], size=4)
    xzr = _operand(1, sdk.mapping["xzr"])
    assert not sdk.decode("MOV", 0, xzr, x0).is_written(0)
    assert sdk.decode("MOV", 0, x0, w0).mnem == "opaque_mov"
    assert sdk.decode("MOV", 0, x0, _operand(11)).mnem == "opaque_mov"
    assert sdk.decode("LDRSW", 0, w0, _operand(2, addr=0x2000)).mnem == "opaque_ldrsw"
    assert sdk.decode("STRB", 0, x0, _operand(4, sdk.mapping["sp"])).mnem == "opaque_strb"
    source = sdk.decode("STR", 0xF90003FF, xzr, _operand(4, sdk.mapping["sp"])).operand(1)
    assert source.kind is OperandKind.IMMEDIATE and source.imm_value == 0
    assert aarch64.register_view(sdk.mapping, 0, 8) is None


def test_strb_w5_sp_17_with_generic_str_name_writes_exactly_one_byte(sdk):
    # In the native store_pair fixture the instruction is printed as STRB
    # but its canonical name is STR and W5 has a four-byte register view.
    op = sdk.decode("STR", 0x390047E5, _operand(1, sdk.mapping["x5"], size=4),
                    _operand(4, sdk.mapping["sp"], addr=17, size=4), aux=2)
    assert op.native_mnem == "strb" and op.mnem == "mov"
    assert op.operand(0).disp == 17 and op.operand_written == (True, False)
    assert [operand.dtype_size for operand in op.operands] == [1, 1]


@pytest.mark.parametrize(("encoded", "operation", "register_size", "access_size", "normalized"), [
    (0x39000000, "strb", 4, 1, "mov"), (0x79000000, "strh", 4, 2, "mov"),
    (0xB9000000, "str", 4, 4, "mov"), (0xF9000000, "str", 8, 8, "mov"),
    (0x39400000, "ldrb", 4, 1, "movzx"), (0x79400000, "ldrh", 4, 2, "movzx"),
    (0xB9400000, "ldr", 4, 4, "mov"), (0xF9400000, "ldr", 8, 8, "mov"),
    (0x39800000, "ldrsb", 8, 1, "movsx"), (0x39C00000, "ldrsb", 4, 1, "movsx"),
    (0x79800000, "ldrsh", 8, 2, "movsx"), (0x79C00000, "ldrsh", 4, 2, "movsx"),
    (0xB9800000, "ldrsw", 8, 4, "movsx"),
])
@pytest.mark.parametrize(("mode", "mode_bits"), [
    ("offset", 0), ("unscaled", 0), ("pre", 0xC00), ("post", 0x400),
])
def test_generic_load_store_name_uses_the_encoding_for_width_sign_and_writeback(
    sdk, encoded, operation, register_size, access_size, normalized, mode, mode_bits,
):
    store = operation.startswith("st")
    base = sdk.mapping["x1"]
    name = "STR" if store else "LDR"
    displacement = 0
    if mode != "offset":
        encoded = (encoded & ~0x01000000) | mode_bits | (0x1F8 << 12)
        displacement = -8
    if mode == "unscaled":
        operation = operation[:2] + "u" + operation[2:]
    instr = sdk.decode(name, encoded | 0x20, _operand(1, sdk.mapping["x0"], register_size),
                       _operand(4, base, addr=displacement & ((1 << 64) - 1)))
    assert instr.native_mnem == operation and instr.mnem == normalized
    ref, reg = (instr.operand(0), instr.operand(1)) if store else (instr.operand(1), instr.operand(0))
    assert ref.dtype_size == access_size and reg.dtype_size == (access_size if store else register_size)
    assert ref.disp == (0 if mode == "post" else displacement)
    assert instr.writeback == (displacement if mode in ("pre", "post") else None)
    assert instr.implicit_reg_writes == ((base,) if mode in ("pre", "post") else ())


@pytest.mark.parametrize(("encoded", "width", "operation", "size"), [
    (0x18000000, 4, "ldr", 4), (0x58000000, 8, "ldr", 8), (0x98000000, 8, "ldrsw", 4),
])
def test_literal_load_size_including_signed_word(sdk, encoded, width, operation, size):
    instr = sdk.decode("LDR", encoded, _operand(1, sdk.mapping["x0"], width), _operand(2, addr=0x1000))
    assert instr.native_mnem == operation and instr.operand(1).dtype_size == size
    assert instr.mnem == ("movsx" if operation == "ldrsw" else "mov")


def test_pair_of_signed_words_can_have_a_generic_ldp_name(sdk):
    instr = sdk.decode("LDP", 0x694007E0, _operand(1, sdk.mapping["x0"]), _operand(1, sdk.mapping["x1"]),
                       _operand(4, sdk.mapping["sp"]))
    assert instr.mnem == "ldpsw"
    assert [(op.disp, op.dtype_size) for op in instr.operands[2:]] == [(0, 4), (4, 4)]


@pytest.mark.parametrize(("canonical", "word", "width"), [
    ("STR", 0x3D000000, 4), ("STR", 0x38200000, 4), ("STR", 0x38000800, 4),
    ("STR", 0x39000000, 8), ("STR", 0x39400000, 4), ("LDR", 0xF9800000, 8),
    ("LDR", 0xB9C00000, 4), ("LDR", 0xD8000000, 8), ("LDR", 0xF8627800, 8),
])
def test_ambiguous_generic_transfer_never_defaults_to_register_width(sdk, canonical, word, width):
    instr = sdk.decode(canonical, word, _operand(1, sdk.mapping["x0"], width),
                       _operand(4, sdk.mapping["x1"]), flags=0)
    assert instr.mnem.startswith("opaque_")
    if canonical == "STR":
        assert instr.is_written(1) and instr.is_repeated
    else:
        assert instr.is_written(0)

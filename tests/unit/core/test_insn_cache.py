"""Cache invalidation and sparse instruction ranges."""

from idanalysister.core.insn_cache import InstructionCache

from ..conftest import EAX, EDX, insn, mem_direct, reg


def test_invalidating_patched_call_refreshes_both_targets(port):
    old_call = insn(0x1000, "call", 5, [mem_direct(0, 0x2000)], written=(False,))
    new_call = insn(0x1000, "call", 5, [mem_direct(0, 0x3000)], written=(False,))
    port.add_instruction(old_call)
    cache = InstructionCache(port)
    assert cache.get(0x1000) == old_call
    assert cache.code_refs_to(0x2000) == (0x1000,)
    assert cache.code_refs_to(0x3000) == ()
    port.add_instruction(new_call)
    cache.invalidate(0x1000)
    assert cache.get(0x1000) == new_call
    assert cache.code_refs_to(0x2000) == ()
    assert cache.code_refs_to(0x3000) == (0x1000,)


def test_sparse_block_visits_heads_in_order_without_decoding_each_byte(port, monkeypatch):
    code = [insn(ea, "nop", 1, []) for ea in (2, 100, 101, 0x100000, 0x200000)]
    port.add_instructions(code)
    decode = port.decode_at
    probes = []

    def counted(ea):
        probes.append(ea)
        assert len(probes) < 12
        return decode(ea)

    monkeypatch.setattr(port, "decode_at", counted)
    assert list(InstructionCache(port).iter_range(0, 0x200000)) == code[:-1]


def test_undecodable_head_after_gap_ends_scan(port, monkeypatch):
    code = [insn(ea, "nop", 1, []) for ea in (2, 100, 101)]
    port.add_instructions(code)
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == 100 else decode(ea))
    assert list(InstructionCache(port).iter_range(0, 200)) == [code[0], None]


def test_missing_read_flag_does_not_prove_a_pure_write():
    partial = insn(0, "xchg", 2, [reg(0, EAX), reg(1, EDX)], written=(True, True), read=(True,))
    assert not partial.is_pure_definition_of(1)

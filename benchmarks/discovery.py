"""Score caller-side discovery on self-contained simulated x86 functions."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import (
    FASTCALL,
    Concrete,
    ConventionBuilder,
    DiscoveryReport,
    FunctionSpec,
    ParamExtractor,
    __version__,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind


@dataclass(frozen=True)
class Reference:
    """One expected call, with its possible final entries and whole input tuples."""

    site: int
    variants: tuple[tuple[int, tuple[int, ...] | None], ...]


# The oracle is handwritten separately from the instruction stream. A writable
# slot contains 0x200 in the chosen execution. A later store replaces it with
# 0x300 in the rewritten case. Both executions count even if we decline to infer
# a target statically. None means no type contract, not a zero-argument call.
REFERENCE = {
    "direct": Reference(0x102, ((0x200, (4, 5)),)),
    "register_copy": Reference(0x104, ((0x300, (5,)),)),
    "thunk": Reference(0x102, ((0x200, (4, 5)),)),
    "readonly_index": Reference(0x103, ((0x300, (5,)),)),
    "split_targets": Reference(0x120, ((0x200, (4, 5)), (0x300, (8,)))),
    "shared_target": Reference(0x120, ((0x200, (4, 5)), (0x200, (7, 8)))),
    "writable": Reference(0x102, ((0x200, (4, 5)),)),
    "rewritten": Reference(0x103, ((0x300, (5,)),)),
    "unbound_import": Reference(0x102, ()),
    "no_signature": Reference(0x103, ((0x400, None),)),
    "target_limit": Reference(0x120, ((0x200, (4, 5)), (0x300, (8,)))),
}


EAX, ECX, EDX, EBX, ESI = 0, 1, 2, 3, 6


def _reg(n, r):
    return Operand(OperandKind.REG, n, reg=r, dtype_size=4)


def _near(ea):
    return Operand(OperandKind.NEAR, 0, addr=ea)


def _insn(ea, mnemonic, *operands):
    writes = tuple(mnemonic == "mov" and i == 0 for i in range(len(operands)))
    return Instruction(
        ea=ea,
        mnem=mnemonic,
        itype=1,
        size=1,
        operands=operands,
        operand_written=writes,
        operand_read=tuple(not w for w in writes),
        is_control_transfer=mnemonic in ("call", "jmp", "jz", "ret"),
    )


def _assign(ea, dst, value):
    reg = dst if isinstance(dst, Operand) else _reg(0, dst)
    return _insn(ea, "mov", reg, Operand(OperandKind.IMMEDIATE, 1, imm_value=value, dtype_size=4))


def _function(port, code, edges=()):
    start, end = code[0].ea, code[-1].ea + 1
    edges = edges or ((start, end),)
    blocks = tuple(
        BasicBlockInfo(
            lo, hi, succ_starts=tuple(succ), pred_starts=tuple(other for other, _, *out in edges if lo in out)
        )
        for lo, hi, *succ in edges
    )
    port.add_instructions(code)
    port.set_function(start, end, blocks)


def _diamond(port, shared):
    _function(
        port,
        [
            _insn(0x100, "test", _reg(0, ESI), _reg(1, ESI)),
            _insn(0x101, "jz", _near(0x110)),
            _assign(0x102, EAX, 0x200),
            _assign(0x103, ECX, 4),
            _assign(0x104, EDX, 5),
            _insn(0x105, "jmp", _near(0x120)),
            _assign(0x110, EAX, 0x200 if shared else 0x300),
            _assign(0x111, ECX, 7),
            _assign(0x112, EDX, 8),
            _insn(0x113, "jmp", _near(0x120)),
            _insn(0x120, "call", _reg(0, EAX)),
        ],
        ((0x100, 0x102, 0x102, 0x110), (0x102, 0x106, 0x120), (0x110, 0x114, 0x120), (0x120, 0x121)),
    )


def _straight(port, case):
    code = [_assign(0x100, ECX, 4), _assign(0x101, EDX, 5)]
    slot = Operand(OperandKind.MEM_DIRECT, 0, addr=0x800, dtype_size=4)
    if case == "direct":
        target = _near(0x200)
    elif case == "register_copy":
        code += [_assign(0x102, EBX, 0x300), _insn(0x103, "mov", _reg(0, EAX), _reg(1, EBX))]
        target = _reg(0, EAX)
    elif case == "thunk":
        _function(port, [_insn(0x500, "jmp", _near(0x200))])
        port.set_thunk(0x500, 0x200)
        target = _near(0x500)
    elif case == "readonly_index":
        port.set_pointer_table(0x800, [0x200, 0x300])
        code.append(_assign(0x102, EAX, 1))
        target = Operand(OperandKind.MEM_DIRECT, 0, addr=0x800, index_reg=EAX, scale=4, dtype_size=4)
    elif case in ("writable", "rewritten"):
        port.set_pointer_table(0x800, [0x200], read_only=case != "writable")
        if case == "rewritten":
            code.append(_assign(0x102, slot, 0x300))
        target = slot
    elif case == "unbound_import":
        port.set_import(0x800, "fixture_import")
        _function(port, [_insn(0x500, "jmp", slot)])
        port.set_thunk(0x500, slot_ea=0x800)
        target = _near(0x500)
    elif case == "no_signature":
        code.append(_assign(0x102, EAX, 0x400))
        target = _reg(0, EAX)
    else:
        raise ValueError(case)
    _function(port, [*code, _insn(code[-1].ea + 1, "call", target)])


def observe(case: str) -> DiscoveryReport:
    port = FakeIdaPort(pointer_size=4)
    for address in (0x200, 0x300, 0x400):
        _function(port, [_insn(address, "ret")])
    if case in ("split_targets", "shared_target", "target_limit"):
        _diamond(port, case == "shared_target")
    else:
        _straight(port, case)
    signatures = {
        0x200: FunctionSpec(FASTCALL, 2),
        0x300: FunctionSpec(ConventionBuilder().reg(0, "edx").build(), 1),
    }
    with ParamExtractor(port) as ex:
        return ex.discover_calls(
            0x100, signatures=signatures, analyze=True, max_targets=1 if case == "target_limit" else 16
        )


def _tuples(site, target):
    """Check claims in evidence and the public aggregate. Never combine marginal candidates."""
    claims = [(True, proof.arguments) for proof in target.evidence if proof.arguments]
    if (result := target.result) is not None:
        same_edge = (site, target.func_ea) == (result.call_ea, result.func_ea)
        claims.append((same_edge, tuple(arg.raw_value for arg in result.arguments)))
    for same_edge, values in claims:
        if all(isinstance(v, Concrete) and type(v.value) is int for v in values):
            yield site, target.func_ea, tuple(v.value for v in values), same_edge


def measure(ref: Reference, report: DiscoveryReport) -> dict[str, int]:
    """Set comparison independent of the production DiscoveryReport.score implementation."""
    expected = {(ref.site, entry) for entry, _ in ref.variants}
    expected_pairs = {(ref.site, entry, args, True) for entry, args in ref.variants if args is not None}
    sites = {s.call_ea for s in report.call_sites}
    candidates = [(s.call_ea, t) for s in report.call_sites for t in s.targets]
    edges = {(site, t.func_ea) for site, t in candidates}
    pairs = {pair for site, t in candidates for pair in _tuples(site, t)}
    return {
        "reference_sites": 1,
        "found_sites": int(ref.site in sites),
        "missed_sites": int(ref.site not in sites),
        "unexpected_sites": len(sites - {ref.site}),
        "unresolved_sites": len({s.call_ea for s in report.call_sites if not s.complete}),
        "truncated_sites": len({s.call_ea for s in report.call_sites if s.truncated}),
        "scan_failures": int(report.scan_failure is not None),
        "correct_edges": len(edges & expected),
        "wrong_edges": len(edges - expected),
        "missed_edges": len(expected - edges),
        "argument_failures": sum(t.failure is not None or t.result is None for _, t in candidates),
        "correct_pairs": len(pairs & expected_pairs),
        "wrong_pairs": len(pairs - expected_pairs),
        "missed_pairs": len(expected_pairs - pairs),
    }


def run() -> dict:
    counts = {name: measure(ref, observe(name)) for name, ref in REFERENCE.items()}
    totals = {key: sum(c[key] for c in counts.values()) for key in next(iter(counts.values()))}
    tp = totals["correct_edges"]
    return {
        "schema_version": 1,
        "idanalysister": __version__,
        "adapter": "simulated-x86-32",
        "cases": counts,
        "totals": totals,
        "site_coverage": totals["found_sites"] / totals["reference_sites"],
        "target_precision": tp / found if (found := tp + totals["wrong_edges"]) else None,
        "target_recall": tp / expected if (expected := tp + totals["missed_edges"]) else None,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, allow_nan=False))

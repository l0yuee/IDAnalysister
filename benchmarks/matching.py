"""Score cross-build review on hand-specified, synthetic x86 functions.

Run with python -m benchmarks.matching. Source identities and expected
offsets serve only the oracle. The matcher receives ordinary reports,
image identities and fingerprints captured without names.
"""

from __future__ import annotations

import hashlib
import json
import platform
from dataclasses import dataclass, replace
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import (
    FASTCALL, BuildIdentity, Concrete, ExtractionReport, ParamExtractor, SiteFingerprint, __version__, compare_builds,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

type Site = tuple[int, int]

_TARGET_RVA = 0x900
# Independently specified x86 byte offsets of the CALL in each instruction pattern.
_OFFSETS = {"literal": 5, "copy": 7, "increment": 8, "zero": 2, "padded": 9}
_AX, _CX = (FakeIdaPort.DEFAULT_REGISTERS[name] for name in ("eax", "ecx"))


@dataclass(frozen=True)
class Source:
    role: str
    rva: int
    pattern: str
    number: int
    inline: bool = False


@dataclass(frozen=True)
class Snapshot:
    image: BuildIdentity
    report: ExtractionReport
    hints: dict[Site, SiteFingerprint]
    truth: dict[str, Site]


_ORIGINAL = (
    Source("open", 0x100, "literal", 7),
    Source("display", 0x200, "copy", 12),
    Source("save", 0x300, "increment", 18),
    Source("close", 0x400, "zero", 0),
)


def _cases():
    a, b, c, d = _ORIGINAL
    yield "relocation", _ORIGINAL, _ORIGINAL
    # The same four callers move. A harmless NOP changes one local fingerprint.
    yield "reorder", _ORIGINAL, (
        replace(c, rva=0x100, pattern="padded"), replace(d, rva=0x200),
        replace(a, rva=0x300), replace(b, rva=0x400),
    )
    # The old operation survives inline. A new, unrelated caller has the
    # same operand shapes as the former call and should be rejected.
    yield "inlining", _ORIGINAL, (a, replace(b, inline=True), c, d, Source("preview", 0x500, "copy", 21))
    # Two distinct sources produce byte-for-byte identical argument setup.
    twin = replace(a, role="display", rva=0x200)
    yield "duplicates", (a, twin, c, d), (replace(twin, rva=0x500), replace(a, rva=0x600), c, d)
    yield "deletion", _ORIGINAL, (a, b, d)


def _reg(index: int, number: int) -> Operand:
    return Operand(OperandKind.REG, index, reg=number, dtype_size=4)


def _mov(ea: int, dest: int, *, number: int | None = None, source: int | None = None) -> Instruction:
    literal = number is not None
    src = Operand(OperandKind.IMMEDIATE, 1, imm_value=number, dtype_size=4) if literal else _reg(1, source)
    return Instruction(ea, "mov", 1, 5 if literal else 2, (_reg(0, dest), src), (True, False), (False, True))


def _body(start: int, target: int, source: Source) -> list[Instruction]:
    """Generate normalized instructions for one source, without consulting the oracle."""
    code = []
    if source.pattern == "copy":
        code += [_mov(start, _AX, number=source.number), _mov(start + 5, _CX, source=_AX)]
    elif source.pattern == "zero":
        code.append(Instruction(start, "xor", 2, 2, (_reg(0, _CX), _reg(1, _CX)), (True, False), (True, True)))
    elif source.pattern in ("increment", "padded"):
        one = Operand(OperandKind.IMMEDIATE, 1, imm_value=1, dtype_size=1)
        code += [_mov(start, _CX, number=source.number - 1),
                 Instruction(start + 5, "add", 3, 3, (_reg(0, _CX), one), (True, False), (True, True))]
        if source.pattern == "padded":
            code.append(Instruction(start + 8, "nop", 4, 1))
    elif source.pattern == "literal":
        code.append(_mov(start, _CX, number=source.number))
    else:
        raise ValueError("unknown synthetic source pattern")
    ea = code[-1].next_ea
    if source.inline:
        code.append(_mov(ea, _AX, source=_CX))
    else:
        op = Operand(OperandKind.NEAR, 0, addr=target, dtype_size=4)
        code.append(Instruction(ea, "call", 5, 5, (op,), (False,), (True,), is_control_transfer=True))
    code.append(Instruction(code[-1].next_ea, "ret", 6, 1, is_control_transfer=True))
    return code


def _install(port: FakeIdaPort, code: list[Instruction]) -> None:
    low, high = code[0].ea, code[-1].next_ea
    port.set_function(low, high, (BasicBlockInfo(low, high, (), ()),))
    port.add_instructions(code)


def _capture(image: BuildIdentity, sources: tuple[Source, ...]) -> Snapshot:
    port = FakeIdaPort(pointer_size=4)
    target = image.image_base + _TARGET_RVA
    _install(port, [_mov(target, _AX, source=_CX), Instruction(target + 2, "ret", 6, 1, is_control_transfer=True)])
    truth = {}
    expected = {}
    for src in sources:
        start = image.image_base + src.rva
        _install(port, _body(start, target, src))
        if not src.inline:
            key = (target, start + _OFFSETS[src.pattern])
            truth[src.role] = key
            expected[key] = Concrete(src.number)
    with ParamExtractor(port) as ex:
        report = ex.extract_calls(target, FASTCALL, 1, trace=True)
        hints = ex.fingerprint_calls(report)
    observed = {(row.func_ea, row.call_ea): row.argument(0).raw_value for row in report.call_sites}
    if observed != expected or len(truth) != report.call_count or not report.complete:
        raise RuntimeError("synthetic calls or argument values differ from the source manifest")
    return Snapshot(image, report, hints, truth)


def _measure(name: str, old: Snapshot, new: Snapshot) -> dict:
    review = compare_builds(
        old.report, new.report, before_build=old.image, after_build=new.image,
        before_fingerprints=old.hints, after_fingerprints=new.hints,
    )
    # Source identities enter scoring only after candidate generation.
    expected = {key: new.truth.get(role) for role, key in old.truth.items()}
    original = review.to_dict()
    automatic = review.score(expected)
    automatic.update(added=len(review.added), removed=len(review.removed), changed=len(review.changed))
    pending = {(left, right) for left, right in expected.items() if right is not None and left not in review.mapping}
    offered = {(pair.before, pair.after) for pair in review.candidates}
    hits = pending & offered
    wrong = offered - pending
    candidates = dict(
        count=len(offered), correct=len(hits), incorrect=len(wrong), eligible=len(pending),
        recall=len(hits) / len(pending) if pending else None,
        ambiguous=len(review.ambiguous_before), truncated=len(review.truncated_before),
    )

    # Try a bad choice when one is available, then verify full undo. On a
    # relocated image, retract an automatic match instead.
    if review.matches:
        pair = review.matches[0]
        review.reject(pair.before, pair.after)
        action = "retract"
    elif offered:
        review.confirm(*min(wrong or offered))
        action = "confirm_wrong" if wrong else "confirm_correct"
    else:
        action = "none"
    trial = dict(action=action, **review.score(expected))
    if action != "none":
        review.undo()
    trial["restored"] = review.to_dict() == original

    # Simulate an analyst with independent source-level correspondence.
    # Include matches found outside the suggestions in a separate count.
    for left, right in sorted(wrong):
        review.reject(left, right)
    for left, right in sorted(pending):
        review.confirm(left, right)
    for role in sorted(old.truth.keys() - new.truth.keys()):
        review.mark_removed(old.truth[role], after_target=new.report.func_ea)
    for role in sorted(new.truth.keys() - old.truth.keys()):
        review.mark_added(new.truth[role], before_target=old.report.func_ea)
    reviewed = dict(
        confirmed=len(pending), outside_suggestions=len(pending - offered), rejected=len(review.rejected),
        added=len(review.added), removed=len(review.removed), remaining=len(review.candidates),
        **review.score(expected),
    )
    undone = 0
    while review.undo():
        undone += 1
    restored = review.to_dict() == original
    if not trial["restored"] or not restored:
        raise RuntimeError("undo failed to restore comparison state")
    return dict(
        case=name, before=len(old.truth), after=len(new.truth), automatic=automatic, candidates=candidates,
        trial=trial, reviewed=reviewed, undo=dict(count=undone, restored=restored),
    )


def _image(base: int, sources: tuple[Source, ...]) -> BuildIdentity:
    # A content ID for this fixed generator. Omit the load address and all
    # source roles, just as a relocated image retains its underlying bytes.
    manifest = sorted((s.rva, s.pattern, s.number, s.inline) for s in sources)
    token = hashlib.sha256(json.dumps(manifest, separators=(",", ":")).encode("ascii")).hexdigest()
    return BuildIdentity("generated", token, base, 0x1000)


def run() -> dict:
    rows = []
    for name, earlier, later in _cases():
        original = _image(0x1000, earlier)
        current = _image(0x5000, later)
        rows.append(_measure(name, _capture(original, earlier), _capture(current, later)))
    return dict(
        fixture="synthetic-x86-v1", package=__version__, python=platform.python_version(),
        reviewer="simulated from source identities", cases=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), ensure_ascii=False, indent=2, allow_nan=False))

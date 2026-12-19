"""Reproduce a two-branch review offline. Pass a new output directory."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from idanalysister import (
    FASTCALL, Concrete, MemoryRequest, ParamExtractor, ReviewSession, SignaturePreset, ValueKind, redacted_preview,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

CALL, RECEIVER = 0x101A, 0x2000


def fixture():
    """Supply the normalized instructions IDA would normally provide."""
    port = FakeIdaPort(pointer_size=4)
    port.set_default_convention("fastcall")
    port.set_memory(0x3000, b"blue")
    port.set_memory(0x4000, b"sunlight")

    def reg(i, n):
        return Operand(OperandKind.REG, i, reg=n, dtype_size=4)

    def move(ea, register, value):
        src = Operand(OperandKind.IMMEDIATE, 1, imm_value=value, dtype_size=4)
        return Instruction(ea, "mov", 1, 5, (reg(0, register), src), (True, False), (False, True))

    def transfer(ea, name, target):
        op = Operand(OperandKind.NEAR, 0, addr=target, dtype_size=4)
        return Instruction(ea, name, 2, 5 if name == "call" else 2, (op,), (False,), (True,),
                           is_control_transfer=True)

    # Depending on EAX, select the address and length together in ECX and EDX.
    port.add_instructions([
        Instruction(0x1000, "test", 1, 2, (reg(0, 0), reg(1, 0)), (False, False), (True, True)),
        transfer(0x1002, "jne", 0x1010),
        move(0x1004, 1, 0x3000), move(0x1009, 2, 4), transfer(0x100E, "jmp", CALL),
        move(0x1010, 1, 0x4000), move(0x1015, 2, 8),
        transfer(CALL, "call", RECEIVER),
    ])
    port.set_function(0x1000, CALL + 5, (
        BasicBlockInfo(0x1000, 0x1004, (0x1004, 0x1010), ()),
        BasicBlockInfo(0x1004, 0x1010, (CALL,), (0x1000,)),
        BasicBlockInfo(0x1010, CALL, (CALL,), (0x1000,)),
        BasicBlockInfo(CALL, CALL + 5, (), (0x1004, 0x1010)),
    ))
    port.set_function(RECEIVER, RECEIVER + 1)
    return port


def run(folder: Path):
    with ParamExtractor(fixture()) as ex:
        before = ex.extract_calls(RECEIVER, FASTCALL, 2, trace=True)
        after = ex.extract_calls(RECEIVER, num_args=2, trace=True)
        paths = ex.extract_paths(CALL, convention=FASTCALL, num_args=2)
        request = MemoryRequest.argument(0, length_from_arg=1)
        memory = ex.trace_memory(CALL, request, convention=FASTCALL, num_args=2)

    pairs = {(p.values[0].value, p.values[1].value) for p in paths.combinations}
    if not paths.complete or pairs != {(0x3000, 4), (0x4000, 8)}:
        raise RuntimeError("Unexpected path coverage")
    contents = {p.location.offset: p.raw_value for p in memory.paths}
    expected = {0x3000: Concrete(b"blue", ValueKind.BYTES), 0x4000: Concrete(b"sunlight", ValueKind.BYTES)}
    if not memory.paths_complete or contents != expected:
        raise RuntimeError("Unexpected memory result")

    session = ReviewSession("synthetic-demo", architecture="x86")
    session.record(before)
    session.set_preset(SignaturePreset(RECEIVER, "fastcall", 2))
    session.annotate(RECEIVER, CALL, decision="confirmed", comment="Checked the two input ranges")
    session.record(after)
    # Values have not changed. The second analysis now assumes the platform ABI.
    if before.diff(after).changed or session.status(RECEIVER, CALL) != "needs_review":
        raise RuntimeError("Unexpected decision after the ABI assumption changed")

    folder.mkdir(parents=True, exist_ok=False)
    after.export_json(folder / "report.json")
    after.export_csv(folder / "report.csv")
    after.export_html(folder / "report.html")
    paths.export_json(folder / "paths.json")
    memory.export_json(folder / "memory.json")
    session.save(folder / "history.json")
    reopened = ReviewSession.open(folder / "history.json", database_id="synthetic-demo")
    diff = reopened.compare().to_dict()
    (folder / "changes.json").write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")
    preview = redacted_preview(reopened.current.selection, session=reopened)
    for extension in ("json", "csv", "html"):
        preview.export(folder / f"redacted.{extension}")
    print("Pairs", [(hex(p), n) for p, n in sorted(pairs)])
    print("Review", reopened.status(RECEIVER, CALL))
    print("Saved", folder)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new private directory")
    run(parser.parse_args().directory)

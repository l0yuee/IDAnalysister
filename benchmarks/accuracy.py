"""Evaluate raw integer extraction. Run from this checkout with python -m benchmarks.accuracy."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tomllib
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import idanalysister
from idanalysister import CDECL, MS_X64, SYSV_X64, ParamExtractor
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

from .compiler_matrix import BITS, COMPILERS, PROFILES, matrix
from .run import CALLER, TARGET, _fixture, _transfer
from .scoring import evaluate

_ROOT = Path(__file__).resolve().parents[1]


def _straight(word, instructions, *, tail=False):
    port = FakeIdaPort(pointer_size=word)
    port.set_memory(0x500000, b"\x78\x56\x34\x12")
    ea = CALLER
    delta = 0
    for mnem, size, *operands in instructions:
        port.set_sp_delta(CALLER, ea, delta)
        if mnem == "push":
            delta -= word
        elif mnem == "sub":
            delta -= operands[1].imm_value
        writes = tuple(i == 0 and mnem != "push" for i in range(len(operands)))
        reads = tuple(not w or mnem in ("add", "sub") for w in writes)
        port.add_instruction(
            Instruction(
                ea,
                mnem,
                1,
                size,
                tuple(operands),
                writes,
                reads,
                implicit_reg_writes=(4,) if mnem == "push" else (),
                lowers_destination=mnem == "sub",
            )
        )
        ea += size
    call = _transfer(ea, "jmp" if tail else "call", TARGET)
    port.set_sp_delta(CALLER, ea, delta)
    port.add_instruction(call)
    port.set_function(CALLER, call.next_ea, (BasicBlockInfo(CALLER, call.next_ea, (), ()),))
    port.set_function(TARGET, TARGET + 1)
    return port, ea


def _cases():
    # Constants here model instruction operands, not the results. The
    # expected values below are specified independently in the oracle.
    def reg(index, number, width=4):
        return Operand(OperandKind.REG, index, reg=number, dtype_size=width)

    def imm(number, width=4, index=1):
        return Operand(OperandKind.IMMEDIATE, index, imm_value=number, dtype_size=width)

    yield (
        "cdecl",
        CDECL,
        _straight(
            4,
            [
                ("push", 5, imm(0xDEADC0DE, index=0)),
                ("mov", 5, reg(0, 2), imm(34)),
                ("push", 1, reg(0, 2)),
                ("mov", 5, reg(0, 1), imm(19)),
                ("add", 3, reg(0, 1), imm(1)),
                ("push", 1, reg(0, 1)),
            ],
        ),
    )
    yield (
        "ms64",
        MS_X64,
        _straight(
            8,
            [
                ("sub", 4, reg(0, 4, 8), imm(40, 8)),
                ("mov", 5, reg(0, 1), imm(0xFFFFFFFE)),
                ("add", 3, reg(0, 1), imm(4)),
                ("mov", 10, reg(0, 2, 8), imm(0xABCD00001234FFFF, 8)),
                ("mov", 7, reg(0, 8), Operand(OperandKind.MEM_DIRECT, 1, addr=0x500000, dtype_size=4)),
                ("mov", 3, reg(0, 9), reg(1, 1)),
                ("mov", 9, Operand(OperandKind.MEM_DISPL, 0, reg=4, disp=32, dtype_size=8), imm(81, 8)),
            ],
        ),
    )
    yield (
        "sysv_tail",
        SYSV_X64,
        _straight(
            8,
            [
                ("mov", 10, reg(0, 0, 8), imm(0x1122334480000001, 8)),
                ("mov", 2, reg(0, 7), reg(1, 0)),
                ("movsxd", 3, reg(0, 6, 8), reg(1, 7)),
            ],
            tail=True,
        ),
    )
    port, (ea,) = _fixture("branch", 1)
    yield "diamond", MS_X64, (port, ea)


def synthetic(*, baseline=None) -> dict:
    answers = {
        "cdecl": ((20,), (34,), (0xDEADC0DE,)),
        "ms64": ((2,), (0xABCD00001234FFFF,), (0x12345678,), (2,), (81,)),
        "sysv_tail": ((0x80000001,), (0xFFFFFFFF80000001,)),
        "diamond": ((1, 2),),
    }
    expected = {f"{name}/{i}": values for name, args in answers.items() for i, values in enumerate(args)}
    observed = {}
    for name, convention, (port, site) in _cases():
        with ParamExtractor(port=port) as ex:
            report = ex.extract_calls(TARGET, convention, len(answers[name]), trace=True)
        if len(report.call_sites) == 1:
            call = report.call_sites[0]
            if call.call_ea == site and call.func_ea == TARGET:
                for i in range(len(answers[name])):
                    if (argument := call.argument(i)) is not None:
                        observed[f"{name}/{i}"] = argument
    return evaluate(expected, observed, baseline=baseline)


def _show(report):
    print(f"IDAnalysister {report['idanalysister']} / {report['suite']} / {report['counts']['total']} samples")
    for build in report.get("configurations", ()):
        print(build["build"], build["status"], "missing", build["counts"]["missing"])
    for key, metric in report["metrics"].items():
        print(key, "n/a" if metric is None else f"{metric:.2%}" if isinstance(metric, float) else metric)
    for row in report["samples"]:
        if row["status"] == "false_concrete":
            print("false concrete", row["key"], row["actual"], "expected", row["expected"])
    for change in report["regressions"]:
        print("regression", change["key"], ", ".join(change["reasons"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    parser.add_argument("--baseline", type=Path, help="previous JSON report")
    parser.add_argument("--fail-on-regression", action="store_true", help="exit 1 on a regression")
    parser.add_argument("--suite", choices=("synthetic", "compiled"), default="synthetic")
    parser.add_argument("--compiler", choices=("all", *COMPILERS), default="all")
    parser.add_argument("--bits", choices=("all", *map(str, BITS)), default="all")
    parser.add_argument("--profile", choices=("all", *PROFILES), default="all")
    args = parser.parse_args(argv)
    if args.fail_on_regression and not args.baseline:
        parser.error("--fail-on-regression requires --baseline")
    if args.suite == "synthetic" and (args.compiler, args.bits, args.profile) != ("all", "all", "all"):
        parser.error("build options require --suite compiled")
    if Path(idanalysister.__file__).resolve().parent != (_ROOT / "src" / "idanalysister").resolve():
        parser.error("run python -m benchmarks.accuracy from this checkout")
    try:
        baseline = json.loads(args.baseline.read_bytes()) if args.baseline else None
        if args.baseline and (not isinstance(baseline, dict) or baseline.get("suite") != args.suite):
            parser.error("baseline must be a report from the same suite")
        if args.suite == "synthetic":
            result = synthetic(baseline=baseline)
        else:
            bits = args.bits if args.bits == "all" else int(args.bits)
            result = matrix(args.compiler, bits, args.profile, baseline=baseline)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    report = {
        "suite": args.suite,
        "idanalysister": project["project"]["version"],
        "python": platform.python_version(),
        "system": platform.system(),
        **result,
    }
    if args.json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        _show(report)
    if args.fail_on_regression and report["regressions"]:
        return 1
    if any(b["status"] != "measured" for b in report.get("configurations", ())):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

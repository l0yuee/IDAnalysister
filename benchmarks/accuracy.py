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
from idanalysister import CDECL, FASTCALL, MS_X64, SYSV_X64, ArgPart, ConventionBuilder, ParamExtractor
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

from .compiler_matrix import BITS, COMPILERS, PROFILES, matrix
from .comparison import read_baseline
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
        elif mnem == "pop":
            delta += word
        elif mnem == "sub":
            delta -= operands[1].imm_value
        writes = tuple(i == 0 and mnem != "push" for i in range(len(operands)))
        reads = tuple(not w or mnem in ("add", "sub", "pxor") for w in writes)
        port.add_instruction(
            Instruction(
                ea,
                mnem,
                1,
                size,
                tuple(operands),
                writes,
                reads,
                implicit_reg_writes=(4,) if mnem in ("push", "pop") else (),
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


def reg(index, number, width=4):
    return Operand(OperandKind.REG, index, reg=number, dtype_size=width)


def imm(number, width=4, index=1):
    return Operand(OperandKind.IMMEDIATE, index, imm_value=number, dtype_size=width)


def _cases():
    # Constants here model instruction operands, not the results. The
    # expected values below are specified independently in the oracle.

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
    return _run_cases(answers, _cases(), baseline)


def _extended_cases():
    def push(value):
        return "push", 5, imm(value, index=0)

    def stack(offset):
        return Operand(OperandKind.MEM_DISPL, 0, reg=4, disp=offset, dtype_size=4)

    yield (
        "aliases",
        FASTCALL,
        _straight(
            4,
            [
                ("mov", 5, reg(0, 1), imm(0x01234567)),
                ("mov", 2, reg(0, 21, 1), imm(0xAB, 1)),
                ("mov", 2, reg(0, 17, 1), imm(0xFF, 1)),
                ("movsx", 3, reg(0, 2), reg(1, 17, 1)),
            ],
        ),
    )
    yield "pop", CDECL, _straight(4, [push(2), push(1), push(7), ("pop", 4, stack(4))])
    wide = ConventionBuilder().stack_offset(0, 0, size=8).build()
    yield "wide", wide, _straight(4, [push(0x31), push(0x42)])
    mixed = (
        ConventionBuilder()
        .split(0, ArgPart(8, 4, reg_name="ecx"), ArgPart(0, 4, reg_name="eax"), ArgPart(4, 4, stack_offset=0))
        .build()
    )
    yield (
        "scattered",
        mixed,
        _straight(
            4,
            [
                ("mov", 5, reg(0, 0), imm(0x10)),
                push(0x20),
                ("mov", 5, reg(0, 1), imm(0x30)),
            ],
        ),
    )
    pair = ConventionBuilder().reg_pair(0, "rax", "rdx", part_size=8).build()
    yield (
        "pair",
        pair,
        _straight(
            8,
            [
                ("mov", 10, reg(0, 2, 8), imm(0x100000000, 8)),
                ("mov", 10, reg(0, 0, 8), imm(0x7FFFFFFF12345678, 8)),
            ],
        ),
    )
    yield (
        "tail",
        CDECL,
        _straight(
            4,
            [
                ("mov", 8, stack(4), imm(42)),
                ("mov", 8, stack(8), imm(43)),
            ],
            tail=True,
        ),
    )
    yield (
        "vector",
        MS_X64,
        _straight(
            8,
            [
                ("mov", 5, reg(0, 0), imm(0xABCDEF)),
                ("movd", 4, reg(0, 200, 16), reg(1, 0)),
                ("movd", 4, reg(0, 1), reg(1, 200, 16)),
                ("pxor", 4, reg(0, 201, 16), reg(1, 201, 16)),
                ("movq", 5, reg(0, 2, 8), reg(1, 201, 16)),
            ],
        ),
    )
    swapped = ConventionBuilder().reg_pair(0, "ah", "al", part_size=1).build()
    yield "swap", swapped, _straight(4, [("mov", 5, reg(0, 0), imm(0x1020ABCD))])
    # Both halves must come from the same path. Cross-pairing creates
    # unexpected candidates even if the two real answers are also present.
    port = FakeIdaPort(pointer_size=4)
    a, b, c, d = CALLER, CALLER + 2, CALLER + 14, CALLER + 24
    for start, low, high in ((b, 1, 2), (c, 3, 4)):
        for ea, register, value in ((start, 0, low), (start + 5, 2, high)):
            port.add_instruction(
                Instruction(ea, "mov", 1, 5, (reg(0, register), imm(value)), (True, False), (False, True))
            )
    port.add_instructions([_transfer(a, "jne", c), _transfer(b + 10, "jmp", d), _transfer(d, "call", TARGET)])
    port.set_function(TARGET, TARGET + 1)
    port.set_function(
        a,
        d + 5,
        (
            BasicBlockInfo(a, b, (b, c), ()),
            BasicBlockInfo(b, c, (d,), (a,)),
            BasicBlockInfo(c, d, (d,), (a,)),
            BasicBlockInfo(d, d + 5, (), (b, c)),
        ),
    )
    yield "correlated", ConventionBuilder().reg_pair(0, "eax", "edx").build(), (port, d)


def extended(*, baseline=None) -> dict:
    """A separate fixed corpus preserves the original suite and denominators."""
    answers = {
        "aliases": ((0x0123ABFF,), (0xFFFFFFFF,)),
        "pop": ((1,), (7,)),
        "wide": ((0x3100000042,),),
        "scattered": ((0x300000002000000010,),),
        "pair": ((0x1000000007FFFFFFF12345678,),),
        "tail": ((42,), (43,)),
        "vector": ((0xABCDEF,), (0,)),
        "swap": ((0xCDAB,),),
        "correlated": ((0x200000001, 0x400000003),),
    }
    return _run_cases(answers, _extended_cases(), baseline)


def _run_cases(answers, cases, baseline):
    expected = {f"{name}/{i}": values for name, args in answers.items() for i, values in enumerate(args)}
    observed = {}
    seen = set()
    for name, convention, (port, site) in cases:
        if name in seen or name not in answers:
            raise ValueError("duplicate or unexpected fixture")
        seen.add(name)
        with ParamExtractor(port=port) as ex:
            report = ex.extract_calls(TARGET, convention, len(answers[name]), trace=True)
        if not report.cancelled and len(report.call_sites) == 1:
            call = report.call_sites[0]
            if all(type(ea) is int for ea in (call.call_ea, call.func_ea, call.caller_ea)) and (
                call.call_ea == site and call.func_ea == TARGET and call.caller_ea == CALLER
            ):
                for i in range(len(answers[name])):
                    matches = [arg for arg in call.arguments if type(arg.index) is int and arg.index == i]
                    if len(matches) == 1:
                        observed[f"{name}/{i}"] = matches[0]
    return evaluate(expected, observed, baseline=baseline, require_full_baseline=True)


def _show(report):
    print(f"IDAnalysister {report['idanalysister']} / {report['suite']} / {report['counts']['total']} samples")
    for build in report.get("configurations", ()):
        print(build["build"], build["status"], "missing", build["counts"]["missing"])
    for key, metric in report["metrics"].items():
        print(key, "n/a" if metric is None else f"{metric:.2%}" if isinstance(metric, float) else metric)
    for key, result in report["analyst"].items():
        print(key, f"{result['count']}/{result['total']}" if isinstance(result, dict) else result)
    if paths := report.get("joint_paths"):
        print("joint calls", f"{paths['exact_calls']}/{paths['calls']}", "extra tuples", paths["extra"])
        for key in paths["regressions"]:
            print("joint regression", key)
    for row in report["samples"]:
        if row["status"] == "false_concrete":
            print("false concrete", row["key"], row["actual"], "expected", row["expected"])
    for change in report["regressions"]:
        print("regression", change["key"], ", ".join(change["reasons"]))
    for item in report["unexpected_candidates"]:
        print("unexpected candidates", item["key"], item["values"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    parser.add_argument("--baseline", type=Path, help="previous JSON report")
    parser.add_argument("--fail-on-regression", action="store_true", help="exit 1 on a regression")
    parser.add_argument(
        "--fail-on-false-concrete", action="store_true", help="exit 1 for any incorrect constant"
    )
    parser.add_argument("--suite", choices=("synthetic", "extended", "compiled", "holdout", "returns", "layout", "warehouse"),
                        default="synthetic")
    parser.add_argument("--fail-on-extra-candidate", action="store_true", help="reject any incorrect candidate")
    parser.add_argument("--compiler", choices=("all", *COMPILERS), default="all")
    parser.add_argument("--bits", choices=("all", *map(str, BITS)), default="all")
    parser.add_argument("--profile", choices=("all", *PROFILES), default="all")
    args = parser.parse_args(argv)
    if args.fail_on_regression and not args.baseline:
        parser.error("--fail-on-regression requires --baseline")
    if args.suite in ("synthetic", "extended") and (args.compiler, args.bits, args.profile) != ("all", "all", "all"):
        parser.error("build options require --suite compiled, returns, layout, warehouse or holdout")
    if Path(idanalysister.__file__).resolve().parent != (_ROOT / "src" / "idanalysister").resolve():
        parser.error("run python -m benchmarks.accuracy from this checkout")
    try:
        baseline = read_baseline(args.baseline) if args.baseline else None
        if args.baseline and baseline.get("suite") != args.suite:
            parser.error("baseline must be a report from the same suite")
        if args.suite == "synthetic":
            result = synthetic(baseline=baseline)
        elif args.suite == "extended":
            result = extended(baseline=baseline)
        else:
            if baseline is not None and baseline.get("system") != platform.system():
                parser.error("compiled baseline requires the same operating system")
            bits = args.bits if args.bits == "all" else int(args.bits)
            result = matrix(args.compiler, bits, args.profile, baseline=baseline, suite=args.suite)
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
    joint = report.get("joint_paths", {})
    if args.fail_on_extra_candidate and (report["unexpected_candidates"] or joint.get("extra")):
        return 1
    if (args.fail_on_regression and (report["regressions"] or joint.get("regressions"))) or (
        args.fail_on_false_concrete and report["counts"]["false_concrete"]
    ):
        return 1
    if (report["counts"]["missing"] or joint.get("missing")
            or any(b["status"] != "measured" for b in report.get("configurations", ()))):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

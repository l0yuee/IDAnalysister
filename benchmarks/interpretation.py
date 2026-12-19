"""Score argument locations, object bytes and typed values independently, without IDA."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import (
    FASTCALL,
    Concrete,
    DataType,
    MemoryEffect,
    MemoryLocation,
    MemoryReport,
    MemoryRequest,
    MemorySummary,
    ParamExtractor,
    Unknown,
    ValueKind,
    __version__,
)
from idanalysister.core.insn_model import Operand, OperandKind

from .accuracy import _straight, imm, reg
from .run import TARGET


@dataclass(frozen=True)
class Reference:
    """None requires an explicit unknown. Omitted reports never earn credit."""

    location: MemoryLocation | None
    raw: bytes | None
    typed: str | int | None


# Handwritten answers independent of the simulated stores, contract and decoder.
GLOBAL = MemoryLocation("absolute", 0x700000)
REFERENCE = {
    "stack_overlap": Reference(MemoryLocation("stack", -4), b"AXY\0", "AXY"),
    "exact_alias": Reference(GLOBAL, b"few\0", "few"),
    "possible_alias": Reference(GLOBAL, None, None),
    "unresolved_pointer": Reference(None, None, None),
    "declared_output": Reference(GLOBAL, b"sun\0", "sun"),
    "unspecified_output": Reference(GLOBAL, None, None),
    "unknown_call": Reference(GLOBAL, None, None),
    "string_limit": Reference(GLOBAL, b"new\0", None),
    "invalid_encoding": Reference(GLOBAL, b"\xff\0\0\0", None),
    "element_count": Reference(GLOBAL, b"A\0B\0\0\0", "AB"),
    "byte_count": Reference(GLOBAL, b"A\0B", None),
    "snapshot": Reference(GLOBAL, b"old\0", "old"),
    "strict_snapshot": Reference(GLOBAL, None, None),
    "partial_field": Reference(GLOBAL, None, 0x1234),
}

ECX, EDX, ESP = 1, 2, 4
KINDS = {bytes: ValueKind.BYTES, str: ValueKind.STRING, int: ValueKind.INT}


def _store(base, value, width=4, offset=0):
    memory = Operand(OperandKind.MEM_DISPL, 0, reg=base, disp=offset, dtype_size=width)
    return "mov", 7, memory, imm(value, width)


def observe(case: str) -> MemoryReport:
    """Use a fresh simulated 32-bit caller and an explicit pointer query per case."""
    code = [("mov", 5, reg(0, ECX), imm(0x700000))]
    request = MemoryRequest.argument(0, 4, data_type=DataType.string("utf-8", 4))
    summaries = {}
    after = case in ("declared_output", "unspecified_output", "unknown_call")
    initial = b"old\0"
    if case == "stack_overlap":
        code = [
            ("sub", 3, reg(0, ESP), imm(4)),
            ("mov", 2, reg(0, ECX), reg(1, ESP)),
            _store(ECX, 0x00434241),
            _store(ECX, 0x5958, 2, 1),
        ]
    elif case in ("exact_alias", "possible_alias"):
        code.append(_store(ECX, 0x0077656E))
        if case == "exact_alias":
            code.append(("mov", 2, reg(0, EDX), reg(1, ECX)))
        code.append(_store(EDX, 0x66, 1))
    elif case == "unresolved_pointer":
        code = [("mov", 2, reg(0, ECX), reg(1, EDX))]
    elif after:
        code.append(_store(ECX, 0x0077656E))
        if case != "unknown_call":
            data = b"sun" if case == "declared_output" else None
            summaries[TARGET] = MemorySummary((MemoryEffect.write(0, 3, data=data),), FASTCALL, 2)
    elif case == "string_limit":
        code.append(_store(ECX, 0x0077656E))
        request = MemoryRequest.argument(0, 4, data_type=DataType.string("utf-8", 3))
    elif case == "invalid_encoding":
        code.append(_store(ECX, 0xFF))
    elif case in ("element_count", "byte_count"):
        code.extend([_store(ECX, 0x00420041), _store(ECX, 0, 2, 4), ("mov", 5, reg(0, EDX), imm(3))])
        request = MemoryRequest.argument(
            0, length_from_arg=1, element_size=2 if case == "element_count" else 1,
            data_type=DataType.string("utf-16-le", 6),
        )
    elif case == "partial_field":
        code.append(_store(ECX, 0x1234, 2))
        initial = None
        request = MemoryRequest.argument(0, 4, data_type=DataType.integer(2))
    elif case not in ("snapshot", "strict_snapshot"):
        raise ValueError(case)

    port, site = _straight(4, code)
    if initial is not None:
        port.set_memory(0x700000, initial)
    mode = "strict" if case == "strict_snapshot" else "balanced"
    with ParamExtractor(port, analysis_mode=mode) as ex:
        return ex.trace_memory(
            site, request, convention=FASTCALL, num_args=2, summaries=summaries, after_call=after
        )


def _display(value):
    if isinstance(value, MemoryLocation):
        return value.to_dict()
    if isinstance(value, bytes):
        return value.hex()
    return value


def _score(expected, actual, *, address=False, missing=False):
    row = {"expected": _display(expected), "observed": None}
    if missing:
        return {**row, "status": "missing"}
    if (address and actual is None) or isinstance(actual, Unknown):
        if isinstance(actual, Unknown):
            row["reason"] = actual.reason.name
        return {**row, "status": "correct_unknown" if expected is None else "missed"}
    if address and isinstance(actual, MemoryLocation):
        value, kind_matches = actual, True
    elif not address and isinstance(actual, Concrete):
        value = actual.value
        row["kind"] = actual.kind.name
        kind_matches = actual.kind is KINDS.get(type(value))
    else:
        return {**row, "status": "invalid", "kind": type(actual).__name__}
    correct = kind_matches and type(value) is type(expected) and value == expected and expected is not None
    row["observed"] = _display(value) if type(value) in (MemoryLocation, bytes, str, int) else type(value).__name__
    return {**row, "status": "correct" if correct else "false_concrete"}


def measure(ref: Reference, report: MemoryReport | None) -> dict:
    """Give three separate verdicts. A missing observation stays in every denominator."""
    return {
        "address": _score(ref.location, report and report.location, address=True, missing=report is None),
        "bytes": _score(ref.raw, report and report.raw_value, missing=report is None),
        "typed": _score(ref.typed, report and report.value, missing=report is None),
        "evidence": report.evidence_level.value if report else None,
        "truncated": report.truncated if report else None,
        "assumptions": list(report.assumptions) if report else [],
    }


def run() -> dict:
    cases = {key: measure(ref, observe(key)) for key, ref in REFERENCE.items()}
    totals = {}
    for field in ("address", "bytes", "typed"):
        rows = [case[field] for case in cases.values()]
        known = sum(row["expected"] is not None for row in rows)
        statuses = ("correct", "correct_unknown", "false_concrete", "missed", "missing", "invalid")
        totals[field] = {
            "known_expected": known,
            "unknown_expected": len(rows) - known,
            **{s: sum(row["status"] == s for row in rows) for s in statuses},
        }
    return {
        "schema_version": 1,
        "idanalysister": __version__,
        "adapter": "simulated-x86-32",
        "cases": cases,
        "totals": totals,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fail-on-false-concrete", action="store_true", help="reject incorrect concrete answers")
    parser.add_argument("--fail-on-regression", action="store_true", help="reject any mismatch with the oracle")
    args = parser.parse_args(argv)
    result = run()
    print(json.dumps(result, indent=2, allow_nan=False))
    for counts in result["totals"].values():
        if args.fail_on_false_concrete and counts["false_concrete"]:
            return 1
        if args.fail_on_regression and counts["correct"] + counts["correct_unknown"] != len(result["cases"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

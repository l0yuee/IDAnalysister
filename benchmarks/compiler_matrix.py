"""Compile only the bundled, freestanding C fixture and analyze temporary objects via idalib."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from idanalysister import CDECL, ArgumentResult, FunctionSpec, ParamExtractor, ReturnPolicy
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype

from . import joint
from .scoring import _baseline, evaluate

COMPILERS = ("gcc", "clang", "msvc")
BITS = (32, 64)
PROFILES = ("debug", "frame", "release")
_SOURCE = Path(__file__).with_name("callers.c")
_HOLDOUT = Path(__file__).with_name("holdout.c")
_LAYOUT = Path(__file__).with_name("layout.c")
_WAREHOUSE = Path(__file__).with_name("warehouse.c")
_WAREHOUSE_TRUTH = {
    "shipping": ((21,), (6, 12), (240, 480)),
    "invoice": ((25,), (32, 64), (175,)),
    "cartons": ((18,), (117,), (50,)),
    "revision": ((126,), (85,), (3,)),
}
_LAYOUT_TRUTH = {
    "grid": ((11,), (64, 256), (3, 12)),
    "packing": ((17,), (2, 4), (37,)),
    "rounded": ((47,), (48,), (7,)),
    "sentinel": ((16,), (65534,), (0xfffffff9,)),
}
_HOLDOUT_TRUTH = {
    "dimensions": ((7,), (360, 640), (360, 640)),
    "select_format": ((9,), (8, 12), (24,)),
    "colors": ((18,), (52,), (86,)),
    "constants": ((0,), (0x80000000,), (0xffffffff,)),
}

# Independent transcription of the source semantics. Optimizations may
# alter a transfer or its shape, never the values in this oracle.
_TRUTH = {
    "pass_direct": ((17,), (23,), (41,)),
    "pass_local": ((20,), (38,), (500,)),
    "pass_call": ((13,), (33,), (77,)),
    "pass_select": ((29, 31), (12,), (34,)),
}


@dataclass(frozen=True)
class Build:
    compiler: str
    bits: int
    profile: str

    @property
    def key(self) -> str:
        return f"{self.compiler}/{self.bits}/{self.profile}"

    def flags(self) -> list[str]:
        debug = self.profile == "debug"
        release = self.profile == "release"
        if self.compiler == "msvc":
            args = ["/nologo", "/c", "/Od" if debug else "/O2", "/Ob2" if release else "/Ob0"]
            if self.bits == 32:
                args.append("/Oy" if release else "/Oy-")
            return [*args, "callers.c"]
        return [
            f"-m{self.bits}",
            "-c",
            "-ffreestanding",
            "-O0" if debug else "-O2",
            *([] if release else ["-fno-inline", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"]),
            "callers.c",
            "-o",
            "callers.obj",
        ]

    def executable(self) -> str | None:
        if self.compiler == "gcc" and os.name == "nt":
            prefix = "i686" if self.bits == 32 else "x86_64"
            cross = shutil.which(f"{prefix}-w64-mingw32-gcc")
            if cross is not None:
                return cross
        if self.compiler != "msvc":
            return shutil.which(self.compiler)
        if os.name != "nt" or not (cl := shutil.which("cl.exe")):
            return None
        # A Visual Studio developer prompt places one target compiler on
        # PATH. Prefer its sibling for the requested target when present.
        arch = "x86" if self.bits == 32 else "x64"
        alternate = Path(cl).parent.parent / arch / "cl.exe"
        if Path(cl).parent.name.lower() in {"x86", "x64", "arm", "arm64"}:
            return str(alternate) if alternate.is_file() else None
        return cl


def _compiler_version(executable, family):
    """Only publish a numeric version, never the local compiler path or full banner."""
    args = {"msvc": [], "gcc": ["-dumpfullversion", "-dumpversion"], "clang": ["--version"]}
    try:
        run = subprocess.run(
            [executable, *args[family]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(rb"\b\d+(?:\.\d+){1,3}\b", run.stdout[:512])
    return match.group().decode("ascii") if match else None


def _ida_version() -> str | None:
    try:
        import ida_kernwin

        version = ida_kernwin.get_kernel_version()
    except (ImportError, OSError, RuntimeError, AttributeError):
        return None
    match = re.match(r"\d+(?:\.\d+){1,3}", version or "")
    return match.group() if match else None


class _Observations(dict):
    def __init__(self):
        super().__init__()
        self.paths = {}


def score_calls(
    extractor: ParamExtractor,
    target: int,
    convention,
    names: dict[int, str],
    truth: dict[str, tuple[tuple[int, ...], ...]],
) -> dict[str, ArgumentResult]:
    """Identify a static transfer by its caller. Ambiguous calls stay missing."""
    if len({len(args) for args in truth.values()}) != 1:
        raise ValueError("expected callers of a single fixed-arity receiver")
    report = extractor.extract_calls(target, convention, len(next(iter(truth.values()))), trace=True)
    if getattr(report, "cancelled", False):
        return {}
    grouped = {}
    for call in report.call_sites:
        if type(call.func_ea) is not int or type(call.caller_ea) is not int:
            continue
        name = names.get(call.caller_ea)
        if call.func_ea == target and name in truth:
            grouped.setdefault(name, []).append(call)
    observed = _Observations()
    for name, calls in grouped.items():
        if len(calls) != 1:
            continue
        if any(len(choices) > 1 for choices in truth[name]):
            result = extractor.extract_paths(calls[0].call_ea, convention=convention, num_args=len(truth[name]))
            observed.paths[name] = joint.observe(result)
        for i in range(len(truth[name])):
            matches = [arg for arg in calls[0].arguments if type(arg.index) is int and arg.index == i]
            if len(matches) == 1:
                observed[f"{name}/{i}"] = matches[0]
    return observed


def _read_object(path: Path, bits: int, idapro, suite="compiled") -> tuple[dict, str]:
    if idapro.open_database(str(path), True) != 0:
        return {}, "load_failed"
    try:
        import ida_auto
        import ida_ida
        import ida_name
        import idautils

        if not ida_auto.auto_wait():
            return {}, "analysis_cancelled"
        is_target = ida_ida.inf_is_64bit() if bits == 64 else ida_ida.inf_is_32bit_exactly()
        if ida_ida.inf_get_procname() != "metapc" or not is_target:
            return {}, "wrong_architecture"
        names = {ea: ida_name.get_name(ea).lstrip("_") for ea in idautils.Functions()}
        targets = [ea for ea, name in names.items() if name == "receive_values"]
        if len(targets) != 1:
            return {}, "missing_target"
        with ParamExtractor() as ex:
            if bits == 32:
                convention = CDECL
            else:
                # A COFF object's AMD64 magic is available before linking.
                # The regular PE convention default is unavailable here.
                with path.open("rb") as obj:
                    abi = "ms_x64" if obj.read(2) == b"\x64\x86" else ex.port.default_convention()
                regs = {"ms_x64": ("rcx", "rdx", "r8"), "sysv_x64": ("rdi", "rsi", "rdx")}.get(abi)
                if regs is None:
                    return {}, "unsupported_abi"
                # Each formal is a 32-bit unsigned, including on x64.
                plan = ConventionBuilder(abi)
                for i, name in enumerate(regs):
                    plan.reg(i, name, size=4)
                convention = plan.build()
            if suite == "returns":
                specs = {}
                for ea, name in names.items():
                    if name != "add_pair" and not name.startswith("add_pair.constprop."):
                        continue
                    count = 2 if name == "add_pair" else 0
                    helper = CDECL
                    if bits == 64:
                        # Explicit register positions alone do not declare a callee's
                        # stack layout, in particular the Microsoft x64 home area.
                        slots = tuple(ArgLocation(i, True, ex.port.register_by_name(reg), size=4)
                                      for i, reg in enumerate(regs[:count]))
                        helper = PrototypeConvention(FunctionPrototype(abi, slots, return_size=4))
                    specs[ea] = FunctionSpec(helper, count, 4)
                with ParamExtractor(return_policy=ReturnPolicy(specs)) as refined:
                    return score_calls(refined, targets[0], convention, names, _TRUTH), "measured"
            truth = _fixture(suite)[1]
            return score_calls(ex, targets[0], convention, names, truth), "measured"
    finally:
        idapro.close_database(False)


def _fixture(suite):
    if suite == "warehouse":
        return _WAREHOUSE, _WAREHOUSE_TRUTH
    if suite == "layout":
        return _LAYOUT, _LAYOUT_TRUTH
    if suite == "holdout":
        return _HOLDOUT, _HOLDOUT_TRUTH
    if suite in ("compiled", "returns"):
        return _SOURCE, _TRUTH
    raise ValueError("unknown compiled fixture")


def _measure(build: Build, compiler: str | None, suite="compiled") -> tuple[dict, str]:
    if compiler is None:
        return {}, "no_compiler"
    try:
        import idapro
    except (ImportError, OSError, RuntimeError):
        return {}, "no_ida"
    # No paths from a baseline are used as commands, filenames or IDBs.
    # All compiler outputs and database sidecars live in this fresh directory.
    with TemporaryDirectory(prefix="idanalysister-accuracy-") as tmp:
        shutil.copyfile(_fixture(suite)[0], Path(tmp) / "callers.c")
        try:
            run = subprocess.run(
                [compiler, *build.flags()],
                cwd=tmp,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {}, "compile_failed"
        binary = Path(tmp) / "callers.obj"
        if run.returncode != 0 or not binary.is_file():
            return {}, "compile_failed"
        return _read_object(binary, build.bits, idapro, suite)


def _check_baseline(baseline: dict, builds: list[Build], source: str) -> dict:
    if baseline.get("source_sha256") != source:
        raise ValueError("missing or changed compiled fixture fingerprint")
    previous = {}
    if type(baseline.get("configurations")) is not list:
        raise ValueError("missing baseline configurations")
    for row in baseline["configurations"]:
        if not isinstance(row, dict) or type(row.get("build")) is not str or row["build"] in previous:
            raise ValueError("invalid or duplicate baseline build")
        previous[row["build"]] = row
    if previous.keys() != {build.key for build in builds}:
        raise ValueError("different compiler, profile or architecture selection")
    measured = {
        key.rsplit("/", 2)[0] for key, sample in _baseline(baseline).items() if sample.status != "missing"
    }
    for build in builds:
        row = previous[build.key]
        if build.key in measured and row.get("status") != "measured":
            raise ValueError(f"unmeasured build contains observed samples for {build.key}")
        if row.get("flags") != build.flags():
            raise ValueError(f"compiler flags differ for {build.key}")
        if row.get("status") not in (
            "measured",
            "no_compiler",
            "no_ida",
            "compile_failed",
            "load_failed",
            "analysis_cancelled",
            "wrong_architecture",
            "missing_target",
            "unsupported_abi",
        ):
            raise ValueError(f"invalid build status for {build.key}")
    return previous


def matrix(compiler="all", bits="all", profile="all", *, baseline=None, suite="compiled") -> dict:
    """Keep unmeasured builds in the denominator and report their status separately."""

    def select(option, choices):
        if option == "all":
            return choices
        if option not in choices:
            raise ValueError(f"unsupported matrix selection {option!r}")
        return (option,)

    choices = product(select(compiler, COMPILERS), select(bits, BITS), select(profile, PROFILES))
    builds = [Build(*triple) for triple in choices]
    fixture, answers = _fixture(suite)
    if baseline is not None and baseline.get("suite", "compiled") != suite:
        raise ValueError("incompatible fixture selection")
    source = hashlib.sha256(fixture.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    previous = _check_baseline(baseline, builds, source) if baseline is not None else {}
    truth = {f"{name}/{i}": values for name, args in answers.items() for i, values in enumerate(args)}
    expected, observed, configurations = {}, {}, []
    expected_paths, paths = {}, {}
    versions, measured = {}, {}
    ida_version = None
    for build in builds:
        executable = build.executable()
        if executable and executable not in versions:
            versions[executable] = _compiler_version(executable, build.compiler)
        rows, status = _measure(build, executable) if suite == "compiled" else _measure(build, executable, suite)
        if status == "measured":
            if ida_version is None:
                ida_version = _ida_version()
            if previous and previous[build.key]["status"] == "measured":
                version = versions.get(executable)
                if not version or version != previous[build.key].get("compiler_version"):
                    raise ValueError(f"unknown or different compiler version for {build.key}")
                if not ida_version or ida_version != baseline.get("ida_version"):
                    raise ValueError("unknown or different IDA version")
            measured.update({f"{build.key}/{key}": value for key, value in truth.items()})
        report = evaluate(truth, rows)
        configurations.append(
            {
                "build": build.key,
                "status": status,
                "flags": build.flags(),
                "compiler_version": versions.get(executable),
                "counts": report["counts"],
                "metrics": report["metrics"],
            }
        )
        expected.update({f"{build.key}/{key}": value for key, value in truth.items()})
        observed.update({f"{build.key}/{key}": value for key, value in rows.items()})
        expected_paths.update({f"{build.key}/{key}": values for key, values in joint.oracle(suite).items()})
        paths.update({f"{build.key}/{key}": item for key, item in getattr(rows, "paths", {}).items()})
    measured_report = evaluate(measured, observed)
    return {
        "suite": suite,
        "source_sha256": source,
        "ida_version": ida_version,
        "configurations": configurations,
        "joint_paths": joint.evaluate(expected_paths, paths, baseline),
        "measured": {"counts": measured_report["counts"], "metrics": measured_report["metrics"]},
        **evaluate(expected, observed, baseline=baseline, require_full_baseline=True),
    }

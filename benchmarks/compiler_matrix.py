"""Compile only the bundled, freestanding C fixture and analyze temporary objects via idalib."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from idanalysister import CDECL, ArgumentResult, ParamExtractor
from idanalysister.conventions.custom_builder import ConventionBuilder

from .scoring import evaluate

COMPILERS = ("gcc", "clang", "msvc")
BITS = (32, 64)
PROFILES = ("debug", "frame", "release")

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
    grouped = {}
    for call in report.call_sites:
        name = names.get(call.caller_ea)
        if call.func_ea == target and name in truth:
            grouped.setdefault(name, []).append(call)
    observed = {}
    for name, calls in grouped.items():
        if len(calls) != 1:
            continue
        for i in range(len(truth[name])):
            if (argument := calls[0].argument(i)) is not None:
                observed[f"{name}/{i}"] = argument
    return observed


def _read_object(path: Path, bits: int, idapro) -> tuple[dict, str]:
    if idapro.open_database(str(path), True) != 0:
        return {}, "load_failed"
    try:
        import ida_auto
        import ida_ida
        import ida_name
        import idautils

        if not ida_auto.auto_wait():
            return {}, "analysis_cancelled"
        if ida_ida.inf_get_procname() != "metapc" or (64 if ida_ida.inf_is_64bit() else 32) != bits:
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
            return score_calls(ex, targets[0], convention, names, _TRUTH), "measured"
    finally:
        idapro.close_database(False)


def _measure(build: Build, compiler: str | None) -> tuple[dict, str]:
    if compiler is None:
        return {}, "no_compiler"
    try:
        import idapro
    except (ImportError, OSError, RuntimeError):
        return {}, "no_ida"
    # No paths from a baseline are used as commands, filenames or IDBs.
    # All compiler outputs and database sidecars live in this fresh directory.
    with TemporaryDirectory(prefix="idanalysister-accuracy-") as tmp:
        shutil.copyfile(Path(__file__).with_name("callers.c"), Path(tmp) / "callers.c")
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
        return _read_object(binary, build.bits, idapro)


def matrix(compiler="all", bits="all", profile="all", *, baseline=None) -> dict:
    """Keep unmeasured builds in the denominator and report their status separately."""

    def select(option, choices):
        if option == "all":
            return choices
        if option not in choices:
            raise ValueError(f"unsupported matrix selection {option!r}")
        return (option,)

    builds = product(select(compiler, COMPILERS), select(bits, BITS), select(profile, PROFILES))
    truth = {f"{name}/{i}": values for name, args in _TRUTH.items() for i, values in enumerate(args)}
    expected, observed, configurations = {}, {}, []
    versions = {}
    for triple in builds:
        build = Build(*triple)
        executable = build.executable()
        if executable and executable not in versions:
            versions[executable] = _compiler_version(executable, build.compiler)
        rows, status = _measure(build, executable)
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
    return {"configurations": configurations, **evaluate(expected, observed, baseline=baseline)}

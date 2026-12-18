"""Integration test fixtures: build the NASM fixture binaries, open each in a
real (headless) IDA session via `idapro`/idalib, and hand tests the
resulting function addresses. Everything here is skipped automatically —
not errored — when IDA/idalib isn't available, so `pytest tests/unit` stays
green on any machine and only `pytest tests/integration` needs a real IDA
Pro installation.

idalib holds one database at a time per process, so every database fixture
is module-scoped: a test module works against exactly one binary, and it is
closed again before the next module opens its own.
"""

import contextlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

#: Fixture name -> (nasm output format, ld emulation or None for a flat binary).
_FIXTURES = {
    "probe": ("elf32", "elf_i386"),
    "callsites32": ("elf32", "elf_i386"),
    "forward32": ("elf32", "elf_i386"),
    "callsites64": ("elf64", "elf_x86_64"),
    "shellcode32": ("bin", None),
}

_DATABASE_SUFFIXES = (".i64", ".idb", ".id0", ".id1", ".id2", ".nam", ".til")


def _idapro_available() -> bool:
    try:
        import idapro  # noqa: F401
    except Exception:
        return False
    return True


def _toolchain_available() -> bool:
    return shutil.which("nasm") is not None and shutil.which("ld") is not None


requires_ida = pytest.mark.skipif(not _idapro_available(), reason="idapro/idalib not importable in this environment")


def _build_fixture(name: str) -> Path:
    source = FIXTURES_DIR / f"{name}.asm"
    binary = FIXTURES_DIR / name
    nasm_format, emulation = _FIXTURES[name]
    if not binary.exists() or binary.stat().st_mtime <= source.stat().st_mtime:
        if not _toolchain_available():
            pytest.skip("nasm/ld not available to build the integration fixture binary")
        if emulation is None:
            subprocess.run(["nasm", "-f", nasm_format, str(source), "-o", str(binary)], check=True)
        else:
            obj_path = FIXTURES_DIR / f"{name}.o"
            subprocess.run(["nasm", "-f", nasm_format, str(source), "-o", str(obj_path)], check=True)
            subprocess.run(["ld", "-m", emulation, "-o", str(binary), str(obj_path)], check=True)
    # A database left over from a previous build would be reopened as-is,
    # silently testing the *old* binary — every function would still be
    # found by name and every assertion would run against stale analysis.
    for suffix in _DATABASE_SUFFIXES:
        (FIXTURES_DIR / f"{name}{suffix}").unlink(missing_ok=True)
    return binary


@contextlib.contextmanager
def open_fixture(name: str, ida_args: str | None = None):
    """Open fixture `name` in a real headless IDA database, discarding the
    database on exit so one module's type edits never leak into the next
    run. Skips (doesn't error) if idapro/idalib or the assembler toolchain
    aren't available."""
    if not _idapro_available():
        pytest.skip("idapro/idalib not importable in this environment")
    binary = _build_fixture(name)

    import idapro

    if ida_args is None:
        idapro.open_database(str(binary), True)
    else:
        idapro.open_database(str(binary), True, ida_args)
    import ida_auto

    ida_auto.auto_wait()
    try:
        yield binary
    finally:
        idapro.close_database(False)


def function_ea(name: str) -> int:
    import ida_funcs
    import ida_idaapi
    import ida_name

    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    assert ea != ida_idaapi.BADADDR, f"function {name!r} not found by IDA auto-analysis"
    assert ida_funcs.get_func(ea) is not None, f"{name!r} not recognized as a function by IDA"
    return ea


def symbol_ea(name: str) -> int:
    import ida_idaapi
    import ida_name

    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    assert ea != ida_idaapi.BADADDR, f"symbol {name!r} not found"
    return ea


def sites_in(report, caller: str) -> list:
    """The call sites of `report` that lie inside function `caller`."""
    import ida_funcs

    pfn = ida_funcs.get_func(function_ea(caller))
    return [s for s in report.call_sites if pfn.start_ea <= s.call_ea < pfn.end_ea]


@pytest.fixture(scope="module")
def ida_session():
    with open_fixture("probe") as binary:
        yield binary


@pytest.fixture(scope="module")
def probe_functions(ida_session):
    names = [
        "target_func",
        "caller_push_seq",
        "caller_reg_indirect",
        "caller_return_chain",
        "decrypt_then_call",
        "caller_tail_call",
        "caller_push_ret_jmp",
        "caller_sib_shadow",
        "caller_in_loop",
        "caller_neg_disp",
        "caller_partial_reg",
    ]
    return {name: function_ea(name) for name in names}

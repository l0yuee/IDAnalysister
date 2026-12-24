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
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

#: Fixture name -> (nasm output format, ld emulation or None for a flat binary).
_FIXTURES = {
    "probe": ("elf32", "elf_i386"),
    "callsites32": ("elf32", "elf_i386"),
    "forward32": ("elf32", "elf_i386"),
    "tracking32": ("elf32", "elf_i386"),
    "tracking64": ("elf64", "elf_x86_64"),
    "workflow64": ("elf64", "elf_x86_64"),
    "interproc32": ("elf32", "elf_i386"),
    "interproc64": ("elf64", "elf_x86_64"),
    "abi32": ("elf32", "elf_i386"),
    "abi64": ("elf64", "elf_x86_64"),
    "callsites64": ("elf64", "elf_x86_64"),
    "effects32": ("elf32", "elf_i386"),
    "effects64": ("elf64", "elf_x86_64"),
    "revision32": ("elf32", "elf_i386"),
    "shellcode32": ("bin", None),
}


def _idapro_available() -> bool:
    try:
        import idapro  # noqa: F401
    except Exception:
        return False
    return True


def _build_fixture(name: str, directory: Path) -> Path:
    if name == "arguments_a64":
        clang = shutil.which("clang")
        if not clang:
            pytest.skip("clang with AArch64 integrated assembler required")
        obj = directory / "arguments_a64.o"
        subprocess.run([clang, "--target=aarch64-linux-gnu", "-c", str(FIXTURES_DIR / "arguments_a64.S"),
                        "-o", str(obj)], check=True, timeout=60)
        return obj
    source = FIXTURES_DIR / f"{name}.asm"
    prebuilt = FIXTURES_DIR / name
    binary = directory / name
    nasm_format, emulation = _FIXTURES[name]
    if prebuilt.exists() and prebuilt.stat().st_mtime > source.stat().st_mtime:
        shutil.copyfile(prebuilt, binary)
        return binary
    if not shutil.which("nasm"):
        pytest.skip("nasm not available to build the integration fixture binary")
    output = binary if emulation is None else directory / f"{name}.o"
    subprocess.run(["nasm", "-f", nasm_format, str(source), "-o", str(output)], check=True)
    if emulation is not None:
        # On Windows, request the exact basename. Rust's LLD wrapper
        # rejects the upper-case .EXE suffix inherited from PATHEXT.
        linker = shutil.which("ld.lld.exe") or shutil.which("ld") or shutil.which("ld.lld")
        if linker is None:
            pytest.skip("ld/ld.lld not available to link the integration fixture binary")
        subprocess.run([linker, "-m", emulation, "-o", str(binary), str(output)], check=True)
    return binary


@contextlib.contextmanager
def open_fixture(name: str, ida_args: str | None = None):
    """Open fixture `name` in a real headless IDA database, discarding the
    database on exit so one module's type edits never leak into the next
    run. Skips (doesn't error) if idapro/idalib or the assembler toolchain
    aren't available."""
    if not _idapro_available():
        pytest.skip("idapro/idalib not importable in this environment")
    import idapro

    # Never delete or reopen a database from another run or a live GUI.
    with TemporaryDirectory(prefix="idanalysister-") as directory:
        binary = _build_fixture(name, Path(directory))
        status = idapro.open_database(str(binary), True, ida_args)
        if status != 0:
            pytest.fail(f"opening {name} in IDA failed with status {status}")
        try:
            import ida_auto

            ida_auto.auto_wait()
            yield binary
        finally:
            idapro.close_database(False)


def function_bounds(ea: int):
    """Obtain the fixture's entry chunk directly from the installed SDK."""
    import ida_funcs

    if hasattr(ida_funcs, "get_func_entry_info") and hasattr(ida_funcs, "func_entry_info_t"):
        info = ida_funcs.func_entry_info_t()
        assert ida_funcs.get_func_entry_info(info, ea), f"not a function at {ea:#x}"
        return info
    info = ida_funcs.get_func(ea)
    assert info is not None, f"not a function at {ea:#x}"
    return info


def function_items(entry: int):
    import ida_funcs

    if hasattr(ida_funcs, "function_item_iterator_t"):
        iterator = ida_funcs.function_item_iterator_t()
        assert iterator.set(entry)
        valid = iterator.first()
        while valid:
            yield iterator.current()
            valid = iterator.next_head()
    else:
        import idautils

        yield from idautils.FuncItems(entry)


def function_ea(name: str) -> int:
    import ida_idaapi
    import ida_name

    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    assert ea != ida_idaapi.BADADDR, f"function {name!r} not found by IDA auto-analysis"
    function_bounds(ea)
    return ea


def symbol_ea(name: str) -> int:
    import ida_idaapi
    import ida_name

    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    assert ea != ida_idaapi.BADADDR, f"symbol {name!r} not found"
    return ea


def transfer_sites(caller: str, callee: str) -> tuple[int, ...]:
    """Direct call and tail-jump heads between two functions in a test IDB."""
    import idautils

    body = set(function_items(function_ea(caller)))
    sites = body.intersection(idautils.CodeRefsTo(function_ea(callee), 0))
    assert sites, f"expected a transfer from {caller} to {callee}"
    return tuple(sorted(sites))


def sites_in(report, caller: str) -> list:
    """The call sites of `report` that lie inside function `caller`."""
    pfn = function_bounds(function_ea(caller))
    return [s for s in report.call_sites if pfn.start_ea <= s.call_ea < pfn.end_ea]


def tracking_query(extractor, name, index, convention=None, num_args=None):
    """Inspect the state immediately before the fixture's single call to observe.

    Use actual IDA instruction heads for access assertions. The fixture
    source fixes the order, but linker addresses and instruction sizes vary.
    """
    import idautils

    start = function_ea(name)
    items = sorted(function_items(start))
    (target,) = set(items).intersection(idautils.CodeRefsTo(function_ea("observe"), 0))
    result = extractor.track_argument(start, index, target, convention=convention, num_args=num_args)
    assert result.failure is None, result.failure
    assert result.value == extractor.resolve_argument_at(start, index, target, convention=convention, num_args=num_args)
    return result, items[:items.index(target)]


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

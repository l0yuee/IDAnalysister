"""Exercise full batches, cooperative cancellation and saved progress on generated fixtures only."""
from __future__ import annotations

import argparse
import json
import math
import platform
import shutil
import subprocess
import sys
import tracemalloc
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import MS_X64, SYSV_X64, Concrete, ParamExtractor, __version__, check_compatibility

from .run import TARGET, _fixture


def _source(n):
    # Keep callers small so the optional decompiler has ordinary per-function inputs.
    body = ["bits 64", "section .text", "global marker:function", "marker:", "mov eax, edi", "ret"]
    batches = []
    for i in range(n):
        if i % 32 == 0:
            name = f"sender{i}"
            batches.append(name)
            body.extend((f"global {name}:function", name + ":", "sub rsp, 8"))
        body.extend((f"mov edi, {i + 1}", "call marker"))
        if i == n - 1 or i % 32 == 31:
            body.extend(("add rsp, 8", "ret"))
    body.extend(("global _start:function", "_start:", *(f"call {s}" for s in batches), "ret"))
    return "\n".join(body) + "\n"


@contextmanager
def _native(count):
    import idapro
    import ida_auto
    import ida_idaapi
    import ida_name
    import ida_typeinf

    nasm = shutil.which("nasm")
    ld = shutil.which("ld.lld.exe") or shutil.which("ld.lld") or shutil.which("ld")
    if not nasm or not ld:
        raise RuntimeError("NASM and an ELF x64 linker are required")
    with TemporaryDirectory(prefix="idanalysister-size-") as folder:
        root = Path(folder)
        (root / "calls.asm").write_text(_source(count), encoding="ascii")
        subprocess.run([nasm, "-f", "elf64", "calls.asm", "-o", "calls.o"], cwd=root, check=True, timeout=90)
        subprocess.run([ld, "-m", "elf_x86_64", "-o", "calls.elf", "calls.o"], cwd=root, check=True, timeout=90)
        start = perf_counter_ns()
        if idapro.open_database(str(root / "calls.elf"), True):
            raise RuntimeError("could not open generated fixture")
        try:
            if not ida_auto.auto_wait():
                raise RuntimeError("auto-analysis cancelled")
            target = ida_name.get_name_ea(ida_idaapi.BADADDR, "marker")
            if target == ida_idaapi.BADADDR:
                raise RuntimeError("missing target in generated fixture")
            # This fixture has a known prototype. Declare it before timing,
            # otherwise first-time inference can legitimately cancel a batch.
            if not ida_typeinf.apply_cdecl(None, target, "int marker(int n);") or not ida_auto.auto_wait():
                raise RuntimeError("could not declare the generated target prototype")
            yield None, target, SYSV_X64, _elapsed(start)
        finally:
            idapro.close_database(False)


@contextmanager
def _simulated(count):
    port, _ = _fixture("batch", count)
    yield port, TARGET, MS_X64, None


def _elapsed(start):
    return (perf_counter_ns() - start) / 1e6


def _check(report, count, trace):
    if not report.complete or report.call_count != count:
        raise RuntimeError(f"expected {count} calls in a complete batch, got {report.call_count}")
    for index, site in enumerate(report.call_sites, 1):
        arg = site.argument(0)
        if not arg or arg.raw_value != Concrete(index) or (trace and not arg.is_unique):
            raise RuntimeError(f"unexpected result at position {index}")


def _timed(ex, target, abi, count, trace, engine):
    started = perf_counter_ns()
    job = ex.start_batch([target], abi, 1, trace=trace, engine_mode=engine)
    job.step()
    setup = _elapsed(started)
    step_times = []
    while not job.done:
        begin = perf_counter_ns()
        job.step()
        step_times.append(_elapsed(begin))
    report = job.result()
    total = _elapsed(started)
    _check(report, count, trace)
    step_times.sort()
    return dict(total_ms=total, setup_ms=setup, steps=len(step_times), max_step_ms=max(step_times),
                step_p95_ms=step_times[math.ceil(len(step_times) * .95) - 1],
                engine_outcomes={k.value: n for k, n in report.statistics().comparisons.items()})


def _resume(ex, target, abi, count):
    settings = dict(database_id=f"generated-{count}", profile_id="one-integer-v1", trace=True)
    job = ex.start_incremental([target], abi, 1, **settings)
    job.step_many(1 + count // 2)
    start = perf_counter_ns()
    job.cancel()
    partial = job.result()
    cancelled_ms = _elapsed(start)
    if not partial.cancelled or partial.call_count != count // 2:
        raise RuntimeError("incorrect cancellation boundary")
    with TemporaryDirectory(prefix="idanalysister-checkpoint-") as folder:
        path = Path(folder) / "part.json"
        start = perf_counter_ns()
        job.save_checkpoint(path)
        save_ms = _elapsed(start)
        size = path.stat().st_size
        start = perf_counter_ns()
        resumed = ex.start_incremental([target], abi, 1, checkpoint=path, **settings)
        while resumed.step_many(128):
            pass
        report = resumed.result()
        resume_ms = _elapsed(start)
    _check(report, count, True)
    fresh = ex.extract_batch([target], abi, 1, trace=True)
    if report != fresh or resumed.reused_sites != count // 2:
        raise RuntimeError(f"resume differed from fresh extraction ({resumed.reuse_status}, {resumed.reused_sites})")
    return dict(cancel_ms=cancelled_ms, resumed_ms=resume_ms, reused_sites=resumed.reused_sites,
                checkpoint_bytes=size, save_ms=save_ms, equals_fresh=True)


def _peak(ex, target, abi, count, trace, engine):
    if tracemalloc.is_tracing():
        return None
    tracemalloc.start()
    try:
        report = ex.extract_batch([target], abi, 1, trace=trace, engine_mode=engine)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    _check(report, count, trace)
    return peak


def _cancel(ex, target, abi, count, trace, engine):
    """Measure cooperative cancellation between calls, separate from the next opportunity to yield."""
    job = ex.start_batch([target], abi, 1, trace=trace, engine_mode=engine)
    for _ in range(1 + count // 2):
        if not job.step():
            raise RuntimeError("unexpectedly short cancellation sample")
    start = perf_counter_ns()
    job.cancel()
    partial = job.result()
    duration = _elapsed(start)
    if not partial.cancelled or partial.call_count != count // 2:
        raise RuntimeError("invalid partial batch")
    return duration


def run(count, *, native=False, hexrays=False):
    if type(count) is not int or not 2 <= count <= 10_000:
        raise ValueError("choose between 2 and 10000 sites")
    if hexrays and not native:
        raise ValueError("--hexrays needs --native")
    source = _native if native else _simulated
    with source(count) as (port, target, cc, auto_ms):
        version = check_compatibility(probe_hexrays=hexrays) if native else None
        if hexrays and not version.hexrays_available:
            raise RuntimeError("no decompiler available")
        capacity = 2 * count + 64
        profiles = [(False, "raw"), (True, "raw")] + ([(True, "compare")] if hexrays else [])
        results = []
        for trace, engine in profiles:
            with ParamExtractor(port=port, cache_size=capacity) as ex:
                for cache in ("cold", "warm"):
                    measure = _timed(ex, target, cc, count, trace, engine)
                    results.append(dict(trace=trace, engine=engine, cache=cache, **measure))
        with ParamExtractor(port=port, cache_size=capacity) as ex:
            progress = _resume(ex, target, cc, count)
        # Additional runs keep memory instrumentation and cancellation
        # probes out of the elapsed-time measurements above.
        for trace, engine in profiles:
            rows = [row for row in results if row["trace"] == trace and row["engine"] == engine]
            with ParamExtractor(port=port, cache_size=capacity) as ex:
                for row in rows:
                    row["peak_python_bytes"] = _peak(ex, target, cc, count, trace, engine)
            with ParamExtractor(port=port, cache_size=capacity) as ex:
                for row in rows:
                    row["cancel_ms"] = _cancel(ex, target, cc, count, trace, engine)
        peak = next(row["peak_python_bytes"] for row in results
                    if row["trace"] and row["engine"] == "raw" and row["cache"] == "cold")
        return dict(schema_version=1, idanalysister=__version__, system=platform.system(),
                    python=platform.python_version(), sites=count, cache_size=capacity,
                    adapter="idalib" if native else "simulated", ida_version=version.ida_version if version else None,
                    auto_analysis_ms=auto_ms, measurements=results, progress=progress, peak_python_bytes=peak)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites", type=int, default=1000)
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--hexrays", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = run(args.sites, native=args.native, hexrays=args.hexrays)
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

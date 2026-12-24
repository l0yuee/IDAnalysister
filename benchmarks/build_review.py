"""Review changed x86 COFF builds using the source manifest only for scoring."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import CDECL, BuildIdentity, ParamExtractor, __version__

from .compiler_matrix import Build, _compiler_version, _ida_version
from .matching import Snapshot, _measure

_BOTH = {"page_east", "page_west", "page_main"}


def _capture(root, compiler, second):
    import idapro

    name = "revised" if second else "original"
    obj = root / f"{name}.obj"
    flags = ["-target", "i686-pc-windows-msvc", "-O2", "-ffreestanding", "-c"]
    if second:
        flags.append("-DSECOND")
    subprocess.run([compiler, *flags, str(Path(__file__).with_name("build_review.c")), "-o", str(obj)],
                   check=True, timeout=30)
    if idapro.open_database(str(obj), True) != 0:
        raise RuntimeError("unable to open self-built object")
    try:
        import ida_auto
        import ida_name
        if not ida_auto.auto_wait():
            raise RuntimeError("automatic analysis cancelled")
        with ParamExtractor() as ex:
            report = ex.extract_calls("emit_count", CDECL, 1, trace=True)
            hints = ex.fingerprint_calls(report)
        names = {site.caller_ea: ida_name.get_name(site.caller_ea).lstrip("_") for site in report.call_sites}
        expected = _BOTH | ({"page_new", "page_wrap"} if second else {"page_old", "bridge"})
        truth = {}
        for site in report.call_sites:
            source = names[site.caller_ea]
            # Follow the source call into the wrapper after the helper was inlined.
            truth["bridge" if source == "page_wrap" else source] = (site.func_ea, site.call_ea)
        if (not report.complete or report.call_count != len(expected)
                or {names[s.caller_ea] for s in report.call_sites} != expected):
            raise RuntimeError("unexpected compiler transformation or missing call")
        return Snapshot(BuildIdentity("pages", name, 0), report, hints, truth)
    finally:
        idapro.close_database(False)


def run():
    compiler = Build("clang", 32, "release").executable()
    if compiler is None:
        raise RuntimeError("requires Clang and IDA")
    with TemporaryDirectory(prefix="review-builds-") as temp:
        old, new = (_capture(Path(temp), compiler, revised) for revised in (False, True))
        result = _measure("compiled-reorder-inline-twins", old, new)
    return dict(package=__version__, clang=_compiler_version(compiler, "clang"),
                ida=_ida_version(), reviewer="simulated from caller identities", result=result)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, allow_nan=False))

"""Compile an independent C family into a temporary little-endian Arm object."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

import pytest

from idanalysister import AAPCS64, Concrete, FunctionSpec, ParamExtractor, ValueKind
from idanalysister.conventions.aapcs64 import aapcs64_scalars

from .conftest import FIXTURES_DIR, _idapro_available, function_ea, transfer_sites

pytestmark = pytest.mark.requires_ida
TYPES = ("i32", "f64", "f32", "i32", *("f64",) * 7, *("i32",) * 7)
DECL = ("void mixed(int a, double b, float c, int d, double f2, double f3, double f4, "
        "double f5, double f6, double f7, double f8, int i2, int i3, int i4, int i5, int i6, int i7, int i8);")


@pytest.fixture(scope="module")
def mixed():
    clang = shutil.which("clang")
    if not clang or not _idapro_available():
        pytest.skip("requires clang and idalib")
    import idapro

    with TemporaryDirectory(prefix="idanalysister-") as directory:
        obj = Path(directory) / "mixed.o"
        subprocess.run([clang, "--target=aarch64-linux-gnu", "-O2", "-ffreestanding", "-c",
                        str(FIXTURES_DIR / "mixed_a64.c"), "-o", str(obj)], check=True, timeout=60)
        assert idapro.open_database(str(obj), True) == 0
        try:
            import ida_auto
            import idc

            ida_auto.auto_wait()
            assert idc.SetType(function_ea("mixed"), DECL)
            yield
        finally:
            idapro.close_database(False)


@pytest.mark.parametrize("use_prototype", (True, False))
def test_two_banks_and_both_overflow_arguments(mixed, use_prototype):
    with ParamExtractor() as ex:
        target = function_ea("mixed")
        site, = transfer_sites("pass_mixed", "mixed")
        cc = None if use_prototype else aapcs64_scalars(*TYPES)
        entries = ex.entry_layout(target, cc, 18)
        assert entries[10].stack_offset == 0 and entries[17].stack_offset == 8
        assert entries[1].reg == ex.port.register_by_name("d0")
        assert entries[2].reg == ex.port.register_by_name("s1")
        assert entries[3].reg == ex.port.register_by_name("x1")
        args = ex.extract_call(site, convention=cc, num_args=18).arguments
        assert [a.raw_value.value for a in args] == [
            23, 1.5, -2.0, 34, 3., 4., 5., 6., 7., 8., 9., 2, 3, 4, 5, 6, 7, 8,
        ]
        assert [a.raw_value.kind for a in args] == [ValueKind.FLOAT if k.startswith("f") else ValueKind.INT
                                                    for k in TYPES]


def test_forwarded_arm_floating_inputs_and_origin(mixed):
    with ParamExtractor() as ex:
        wrapper = function_ea("leave_mixed")
        site, = transfer_sites("leave_mixed", "mixed")
        abi = aapcs64_scalars(*TYPES)
        specs = {ea: FunctionSpec(abi, 18, 0) for ea in (wrapper, function_ea("mixed"))}
        relation = ex.summarize_function(wrapper, signatures=specs).call(site)
        assert relation.forwarding == tuple((i, i) for i in range(18))
        for index, value in [(1, 1.5), (2, -2.), (10, 9.)]:
            origin = ex.trace_origin(site, index, signatures=specs)
            assert origin.value == Concrete(value, ValueKind.FLOAT), origin


def test_unsigned_and_signed_extended_index_never_use_the_base_word(mixed):
    with ParamExtractor() as ex:
        site, = transfer_sites("read_index", "consume_pair")
        args = ex.extract_call(site, convention=AAPCS64, num_args=2).arguments
        assert [a.raw_value for a in args] == [Concrete(19), Concrete(41)]

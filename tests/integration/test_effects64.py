"""64-bit counterpart of test_effects.py (`fixtures/effects64.asm`)."""

import pytest

from idanalysister import SYSV_X64, ParamExtractor, Unknown
from idanalysister.core.bitslice import int_of

from .conftest import open_fixture, sites_in

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def effects64():
    with open_fixture("effects64"):
        yield


def passed_by(caller, **options):
    [site] = sites_in(ParamExtractor().extract_calls("sink", **options), caller)
    return [argument.raw_value for argument in site.arguments]


@pytest.mark.parametrize("caller", ["vex_store", "scatter_store", "masked_store", "kernel_read"])
def test_64_bit_value_that_may_have_been_overwritten(effects64, caller):
    assert isinstance(passed_by(caller, convention=SYSV_X64, num_args=1)[0], Unknown)


@pytest.mark.parametrize("caller, expected", [("address_32_bit", 0xFFFFFFFF), ("narrow_loads", 0x7F)])
def test_64_bit_value(effects64, caller, expected):
    assert int_of(passed_by(caller, convention=SYSV_X64, num_args=1)[0]) == expected

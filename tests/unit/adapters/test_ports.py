"""Behavior shared by the in-memory and IDA adapters."""

import pytest

from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.adapters.ida_port_impl import IdaPortImpl

from ..conftest import RDI, RSI, blocks


@pytest.mark.parametrize("size", [0, -1])
def test_invalid_integer_read_does_not_return_zero(size):
    for port in (FakeIdaPort(), IdaPortImpl()):
        assert port.read_int(0x1000, size) is None


def test_replacing_a_fake_function_discards_its_old_flowchart(port):
    port.set_function(10, 30, blocks=blocks((10, 30)))
    port.set_function(10, 20)
    assert port.get_flowchart_blocks(10) == ()


def test_fake_x64_call_clobbers_follow_the_platform(port64):
    common = port64.call_clobbered_registers()
    assert {port64.register_by_name("r10"), port64.register_by_name("r11")} <= common
    assert not {RSI, RDI} & common
    port64.set_default_convention("sysv_x64")
    assert port64.call_clobbered_registers() == common | {RSI, RDI}

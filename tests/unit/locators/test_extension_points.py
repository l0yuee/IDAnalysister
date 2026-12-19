"""Verifies the documented extension mechanism: a brand-new instruction
form (here, `not reg`) can be added by writing one Locator and registering
it on a session's own registry, with zero changes to core/ or any other
locator module."""

from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.values import Concrete
from idanalysister.locators.base import default_registry
from idanalysister.locators.extension_points import register_example
from idanalysister.locators.register_locators import MovRegRegLocator

from ..conftest import EAX, ESI, ESP, imm, insn, mem_displ, reg

FUNC = 0x401000
END = 0x401100


def test_not_locator_unregistered_by_default_yields_unsupported(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0)]),
            insn(0x401005, "not", 2, [reg(0, EAX)]),
        ]
    )
    port.set_function(FUNC, END, blocks=(BasicBlockInfo(FUNC, END, (), ()),))
    registry = default_registry()  # NotLocator is intentionally not built in
    resolver = BackwardResolver(port, InstructionCache(port), registry)
    result = resolver.resolve_register(EAX, 0x401007)
    assert not result.is_known


def test_registering_extension_locator_makes_it_resolvable(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0)]),
            insn(0x401005, "not", 2, [reg(0, EAX)]),
        ]
    )
    port.set_function(FUNC, END, blocks=(BasicBlockInfo(FUNC, END, (), ()),))
    registry = default_registry()
    register_example(registry)  # the one line a user adds
    resolver = BackwardResolver(port, InstructionCache(port), registry)
    result = resolver.resolve_register(EAX, 0x401007)
    assert isinstance(result, Concrete) and result.value == 0xFFFFFFFF


def test_registering_a_locator_refreshes_cached_stack_aliases(port):
    class CopyLocator(MovRegRegLocator):
        def matches(self, instr):
            return instr.mnem == "copy"

    code = [
        insn(FUNC, "mov", 5, [mem_displ(0, ESP, -4), imm(1, 3)]),
        insn(FUNC + 5, "copy", 2, [reg(0, ESI), reg(1, ESP)]),
        insn(FUNC + 7, "mov", 5, [mem_displ(0, ESI, -4), imm(1, 7)]),
        insn(FUNC + 12, "nop", 1, []),
    ]
    port.add_instructions(code)
    port.set_function(FUNC, END, blocks=(BasicBlockInfo(FUNC, END, (), ()),))
    for instr in code:
        port.set_sp_delta(FUNC, instr.ea, 0)
    registry = default_registry()
    resolver = BackwardResolver(port, InstructionCache(port), registry)
    assert resolver.resolve_memory(ESP, -4, FUNC + 12, 4) == Concrete(3)
    registry.register(CopyLocator())
    assert resolver.resolve_memory(ESP, -4, FUNC + 12, 4) == Concrete(7)


def test_builtin_classification_is_independent_of_session_and_inherited_names(monkeypatch):
    from idanalysister.locators import base

    class CustomCopy(MovRegRegLocator):
        pass

    monkeypatch.setattr(base, "_builtin_types", ())
    custom = CustomCopy()
    assert custom.name == MovRegRegLocator.name
    assert not base.is_builtin_locator(custom)
    session = default_registry()
    assert all(base.is_builtin_locator(item) for item in session.all())
    session.register(custom, priority=10)
    monkeypatch.setattr(base, "default_registry", lambda: None)
    assert not base.is_builtin_locator(custom)
    assert base.is_builtin_locator(MovRegRegLocator())

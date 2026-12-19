"""Automatic cache invalidation, opt-out, observer teardown and fallback."""

import gc
import sys
import weakref
from types import SimpleNamespace

import pytest

from idanalysister import FASTCALL, Concrete, ParamExtractor
from idanalysister.adapters.idb_events import TypeEvent, subscribe
from idanalysister.core.insn_model import Operand, OperandKind

from ..conftest import ECX, blocks, imm, insn, reg

START, SITE, TARGET = 0x100, 0x105, 0x200


def setup(port, value, target=TARGET):
    port.set_function(START, SITE + 5, blocks((START, SITE + 5)))
    port.add_instruction(insn(START, "mov", 5, [reg(0, ECX), imm(1, value)]))
    port.add_instruction(insn(SITE, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,)))


def extract(ex):
    return ex.extract_call(SITE, convention=FASTCALL, num_args=1).argument(0).raw_value


def test_warm_cache_and_changed_target(port, monkeypatch):
    setup(port, 12)
    with ParamExtractor(port) as ex:
        assert extract(ex) == Concrete(12)
        assert not ex.extract_calls(TARGET + 1, FASTCALL, 1).call_sites
        with monkeypatch.context() as m:
            m.setattr(port, "decode_at", lambda ea: pytest.fail("warm decode"))
            m.setattr(port, "code_refs_to", lambda ea: pytest.fail("warm xref"))
            assert extract(ex) == Concrete(12)
            assert ex.extract_calls(TARGET + 1, FASTCALL, 1).complete
        setup(port, 13, TARGET + 1)
        assert ex.extract_calls(TARGET + 1, FASTCALL, 1).unique_values(0) == (Concrete(13),)
        assert not ex.extract_calls(TARGET, FASTCALL, 1).call_sites
        assert ex.cache.generation == 1


def test_forward_queries_cannot_reuse_instructions_after_edit(port):
    setup(port, 10)
    with ParamExtractor(port) as ex:
        assert ex.resolve_argument_at(START, 0, SITE, FASTCALL, 1) == Concrete(10)
        setup(port, 11)
        assert ex.track_argument(START, 0, SITE, FASTCALL, 1).value == Concrete(11)


def test_manual_mode(port, monkeypatch):
    setup(port, 42)
    monkeypatch.setattr(port, "watch_database", lambda _: pytest.fail("must not subscribe"))
    with ParamExtractor(port, auto_invalidate=False) as ex:
        assert extract(ex) == Concrete(42)
        setup(port, 11)
        assert extract(ex) == Concrete(42)
        ex.cache.invalidate()
        assert extract(ex) == Concrete(11)
    with pytest.raises(ValueError, match="auto_invalidate"):
        ParamExtractor(port, auto_invalidate=0)


@pytest.mark.parametrize("mode", ["counter", "watch", "none"])
def test_counter_and_registration_failures_do_not_leave_stale_answers(mode, port, monkeypatch):
    def fail(*args):
        raise RuntimeError("unavailable")

    setup(port, 42)
    monkeypatch.setattr(
        port, "database_revision", {"counter": fail, "watch": lambda: 0, "none": lambda: None}[mode]
    )
    if mode == "watch":
        monkeypatch.setattr(port, "watch_database", fail)
    with ParamExtractor(port) as ex:
        assert extract(ex) == Concrete(42)
        setup(port, 11)
        assert ex.extract_batch([TARGET], FASTCALL, 1).unique_values(0) == (Concrete(11),)


def test_independent_subscriptions_and_close(port, monkeypatch):
    active = []

    def subscribe(callback):
        active.append(callback)
        return lambda: active.remove(callback)

    setup(port, 4)
    monkeypatch.setattr(port, "watch_database", subscribe)
    first, second = ParamExtractor(port), ParamExtractor(port)
    assert extract(first) == extract(second) == Concrete(4)
    assert len(active) == 2
    for observer in active:
        observer()
    assert first.cache.generation == 0  # deferred until a query boundary
    assert extract(first) == Concrete(4)
    assert first.cache.generation == 1 and second.cache.generation == 0
    first.close()
    first.close()
    assert len(active) == 1
    with pytest.raises(RuntimeError, match="closed"):
        extract(first)
    ref = weakref.ref(second)
    del second
    gc.collect()
    assert ref() is None and not active


@pytest.mark.parametrize("change", [START, TARGET, None, TypeEvent.LOCAL_TYPES])
def test_only_unrelated_decompiler_type_updates_can_continue(change, monkeypatch, port):
    setup(port, 4)
    observers = []
    monkeypatch.setattr(port, "watch_database", observers.append)
    with ParamExtractor(port) as ex:
        job = ex.start_batch([TARGET], FASTCALL, 1)
        assert job.step()
        with ex._guard.decompiling(TARGET):
            observers[0](change)
        batch = job.run()
        assert batch.complete == (change in (START, TypeEvent.LOCAL_TYPES))
        assert batch.cancelled == (change not in (START, TypeEvent.LOCAL_TYPES))
        assert ex.cache.generation == 1
        observers[0](START)
        assert extract(ex) == Concrete(4) and ex.cache.generation == 2


def test_hook_installation_rolls_back_on_partial_failure(monkeypatch):
    events = []

    class Hook:
        def hook(self):
            events.append(type(self).__name__)
            return len(events) == 1

        def unhook(self):
            events.append("unhook")

    monkeypatch.setitem(sys.modules, "ida_idp", SimpleNamespace(IDP_Hooks=Hook, IDB_Hooks=Hook))
    with pytest.raises(RuntimeError, match="rejected"):
        subscribe(lambda: None)
    assert events == ["Edits", "References", "unhook"]


def test_ida_hooks_never_veto_a_reference_and_release_exactly_once(monkeypatch):
    hooks = []
    released = []
    edits = []

    class Hook:
        def hook(self):
            hooks.append(self)
            return True

        def unhook(self):
            released.append(self)

    monkeypatch.setitem(sys.modules, "ida_idp", SimpleNamespace(IDP_Hooks=Hook, IDB_Hooks=Hook))
    detach = subscribe(lambda ea=None: edits.append(ea))
    database, processor = hooks
    database.byte_patched(123, 0)
    database.frame_udm_changed(123, 0)
    database.function_updated(123)
    database.local_types_changed()
    database.closebase()
    assert processor.ev_add_cref(1, 2, 3) == processor.ev_del_cref(1, 2, False) == 0
    assert edits == [None, 123, None, TypeEvent.LOCAL_TYPES, None, None, None]
    detach()
    detach()
    assert released == [processor, database]

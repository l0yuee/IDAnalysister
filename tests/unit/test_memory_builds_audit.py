"""Cross-module regressions from the memory, checkpoint and relocation review."""

from dataclasses import replace

import pytest

from idanalysister import (
    FASTCALL,
    ArgumentResult,
    ArgumentTrace,
    CallSiteResult,
    Concrete,
    EvidenceStep,
    ExtractionReport,
    ParamExtractor,
    Unknown,
    UnknownReason,
    ValueKind,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.api.builds import BuildIdentity, compare_builds

from .conftest import ECX, blocks, insn, mem_direct, reg
from .test_incremental import _call


OLD = BuildIdentity("fixture", "image", 0x1000, 0x3000)
NEW = replace(OLD, image_base=0x5000)


def load_report(image, kind):
    port = FakeIdaPort(pointer_size=4)
    base = image.image_base
    data = base + 0x600
    if kind == "clobber":
        definition = _call(base, base + 0x500)
    else:
        definition = insn(base, "mov", 5, [reg(0, ECX), mem_direct(1, data)])
        if kind == "memory":
            port.set_memory(data, b"ABCD")
    port.set_function(base, base + 10, blocks((base, base + 10)))
    port.add_instructions([definition, _call(base + 5, base + 0x2000)])
    with ParamExtractor(port) as ex:
        return ex.extract_calls(base + 0x2000, FASTCALL, 1, trace=True)


@pytest.mark.parametrize("kind", ["memory", "unmapped", "clobber"])
def test_relocation_real_trace_does_not_change_with_same_image(kind):
    before, after = load_report(OLD, kind), load_report(NEW, kind)
    comparison = compare_builds(before, after, before_build=OLD, after_build=NEW)
    assert len(comparison.matches) == 1
    assert not comparison.changed
    assert not comparison.configuration_changed


@pytest.mark.parametrize("kind", ["integer", "string", "unknown"])
def test_relocation_preserves_user_text_and_integer_literals(kind):
    def manual(image):
        base = image.image_base
        data = base + 0x600
        custom_text = f"application value {data:#x}"
        if kind == "integer":
            value = Concrete(data)
        elif kind == "string":
            value = Concrete(custom_text, ValueKind.STRING)
        else:
            value = Unknown(UnknownReason.MEMORY_READ_FAILED, custom_text)
        trace = ArgumentTrace((EvidenceStep("custom", base, custom_text),), is_complete=True)
        arg = ArgumentResult(0, value, value, trace=trace)
        return ExtractionReport(base + 0x2000, (CallSiteResult(base + 5, base + 0x2000, (arg,), base),))

    comparison = compare_builds(manual(OLD), manual(NEW), before_build=OLD, after_build=NEW)
    fields = comparison.changed[0].arguments[0].fields
    assert {"raw", "processed", "evidence"}.issubset(fields)


@pytest.mark.parametrize("width", [4, 8])
def test_call_overwrites_absolute_stack_return_slot_even_for_readonly_callee(width):
    from idanalysister import CDECL, MS_X64
    from idanalysister.memory import MemoryRequest, MemorySummary

    from .conftest import ESP, imm
    from .test_object_memory import DATA, SITE, call, setup

    port = FakeIdaPort(pointer_size=width)
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [reg(0, ESP, width), imm(1, DATA + width, width)]),
        insn(0x1001, "mov", 1, [mem_direct(0, DATA), imm(1, 0x44434241)]),
        call(0x1002, 0x3000),
    )
    query = MemoryRequest.absolute(DATA, 4)
    before = ex.trace_memory(0x1002, query)
    assert before.value == Concrete(b"ABCD", ValueKind.BYTES)
    contract = MemorySummary((), CDECL if width == 4 else MS_X64)
    after = ex.trace_memory(SITE, query, summaries={0x3000: contract})
    assert after.value != before.value
    if after.value.is_known:
        assert after.value == Concrete((0x1003).to_bytes(4, "little"), ValueKind.BYTES)


@pytest.mark.parametrize("change", ["none", "first_address", "extra_address", "layout"])
def test_relocation_returns_policy_is_compared_by_function_rva_and_layout(change):
    from idanalysister import FunctionSpec, ReturnPolicy

    from .conftest import EAX
    from .test_return_transport import function, materialize, transfer

    def snapshot(image, edit):
        port = FakeIdaPort(pointer_size=4)
        base = image.image_base
        helper, sink = base + 0x80, base + 0x200
        function(
            port,
            materialize(base, ECX, 7),
            transfer(base + 1, helper),
            insn(base + 2, "mov", 1, [reg(0, ECX), reg(1, EAX)]),
            transfer(base + 3, sink),
        )
        function(port, insn(helper, "mov", 1, [reg(0, EAX), reg(1, ECX)]), insn(helper + 1, "ret", 1, []))
        signatures = {
            helper + (8 if edit == "first_address" else 0): FunctionSpec(FASTCALL, 1, 4),
            base + (0x150 if edit == "extra_address" else 0x100): FunctionSpec(
                FASTCALL, 2 if edit == "layout" else 1, 4
            ),
        }
        with ParamExtractor(port, return_policy=ReturnPolicy(signatures)) as ex:
            return ex.extract_calls(sink, FASTCALL, 1, trace=True)

    before, after = snapshot(OLD, "none"), snapshot(NEW, change)
    comparison = compare_builds(before, after, before_build=OLD, after_build=NEW)
    if change == "none":
        assert not comparison.changed
        assert not comparison.configuration_changed
    else:
        assert comparison.configuration_changed == ((OLD.image_base + 0x200, NEW.image_base + 0x200),)


@pytest.mark.parametrize("mnemonic", ["bts", "btr", "btc"])
@pytest.mark.parametrize("offset", [32, -32])
def test_memory_bit_index_can_write_an_adjacent_word(port, mnemonic, offset):
    from idanalysister.memory import MemoryRequest

    from .conftest import imm
    from .test_object_memory import DATA, SITE, setup

    slot = DATA + offset // 8
    original = 1 if mnemonic == "btr" else 0
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, slot), imm(1, original)]),
        insn(0x1001, "mov", 1, [reg(0, ECX), imm(1, offset & 0xFFFFFFFF)]),
        insn(0x1002, mnemonic, 1, [mem_direct(0, DATA), reg(1, ECX)], read=(True, True)),
    )
    report = ex.trace_memory(SITE, MemoryRequest.absolute(slot, 4))
    if report.value.is_known:
        assert report.value == Concrete((original ^ 1).to_bytes(4, "little"), ValueKind.BYTES)


@pytest.mark.parametrize("mnemonic", ["maskmovdqu", "vmaskmovdqu", "maskmovq"])
def test_implicit_masked_write_through_edi_prevents_known_old_bytes(port, mnemonic):
    from idanalysister.memory import MemoryRequest

    from .conftest import EDI, imm
    from .test_object_memory import DATA, SITE, setup

    size = 8 if mnemonic == "maskmovq" else 16
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 0)]),
        insn(0x1001, "mov", 1, [reg(0, EDI), imm(1, DATA)]),
        insn(0x1002, mnemonic, 1, [reg(0, 16, size), reg(1, 17, size)], written=(False, False)),
    )
    report = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert not report.value.is_known


@pytest.mark.parametrize(
    "engine,failed",
    [
        ("compare", "primary"),
        ("compare", "secondary"),
        ("compare", "nested"),
        ("fallback", "primary"),
        ("fallback", "secondary"),
        ("raw", "nested"),
    ],
)
def test_checkpoint_must_retry_transient_failures_inside_engine_evidence(port, monkeypatch, engine, failed):
    from idanalysister import MemoryRef
    from idanalysister.adapters import hexrays_backend

    from .test_incremental import _job, _prepare, TARGET

    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    ex = _prepare(port, engine_mode=engine)
    transient = Unknown(UnknownReason.ADAPTER_ERROR, "temporarily unavailable")
    nested = MemoryRef(0x800, transient)
    primary = ex._resolve_slot
    retrying = True

    def read_instruction(*args, **kwargs):
        if failed == "secondary" and engine == "fallback":
            return Unknown(UnknownReason.NO_DEFINITION_FOUND)
        if retrying and failed == "primary":
            return transient
        if retrying and engine == "raw":
            return nested
        return primary(*args, **kwargs)

    def decompile(*args):
        if retrying and failed != "primary":
            return {0: nested if failed == "nested" else transient}
        return {0: Concrete(23)}

    monkeypatch.setattr(ex, "_resolve_slot", read_instruction)
    if engine != "raw":
        monkeypatch.setattr(ex._hexrays, "resolve_call_args", decompile)
    initial = _job(ex, targets=[TARGET])
    first = initial.run()
    saved = initial.checkpoint()
    retrying = False
    current = _job(ex, targets=[TARGET], checkpoint=saved)
    resumed = current.run()
    expected = _job(ex, targets=[TARGET]).run()
    assert first.to_dict() != expected.to_dict()
    assert resumed.to_dict() == expected.to_dict()
    assert current.reused_sites == 0


@pytest.mark.parametrize("change", ["none", "module", "build", "rva"])
def test_same_absolute_address_cannot_confirm_a_note_for_another_build(change, tmp_path):
    from idanalysister.api.workbench import ReviewSession

    book = ReviewSession("workbook", architecture="x86")
    report = load_report(OLD, "memory")
    (site,) = report.call_sites
    position = site.func_ea, site.call_ea, 0
    current = {
        "none": OLD,
        "module": replace(OLD, module="other module"),
        "build": replace(OLD, build_id="other image"),
        "rva": replace(OLD, image_base=0x800),
    }[change]
    book.record(report)
    book.set_build(OLD)
    note = book.annotate(*position, decision="confirmed", comment="checked for this image")
    book.record(report)
    book.set_build(current)
    filename = tmp_path / "history.json"
    book.save(filename)
    for snapshot in (book, ReviewSession.open(filename)):
        assert snapshot.note(*position) == note
        assert snapshot.status(*position) == ("confirmed" if change == "none" else "needs_review")
        snapshot.back()
        assert snapshot.status(*position) == "confirmed"

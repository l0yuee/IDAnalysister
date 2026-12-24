"""Public interprocedural API, including cache scope and diagnostics."""

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from idanalysister import (
    CDECL,
    FASTCALL,
    MS_X64,
    Concrete,
    ConventionError,
    FunctionSpec,
    FunctionSummary,
    OriginResult,
    ParamExtractor,
    Unknown,
    UnknownReason,
)
from idanalysister.adapters.ida_port_impl import IdaPortImpl
from idanalysister.conventions.base import ArgSlot, SlotKind
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind

from ..conftest import EAX, ECX, ESP, blocks, imm, insn, mem_displ, reg

LEFT, RIGHT, WRAP, LEAF = 0x401000, 0x401100, 0x402000, 0x403000
PROTO = FunctionPrototype("fastcall", (ArgLocation(0, True, ECX, size=4),), return_size=4)
SPECS = {ea: FunctionSpec(FASTCALL, 1) for ea in (WRAP, LEAF)}


def _call(ea, target):
    return insn(ea, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def _function(port, *code):
    start, end = code[0].ea, code[-1].next_ea + 1
    port.set_function(start, end, blocks((start, end)))
    port.add_instructions([*code, insn(end - 1, "ret", 1, [])])


@pytest.fixture
def graph(port):
    for ea, n in ((LEFT, 41), (RIGHT, 72)):
        _function(port, insn(ea, "mov", 5, [reg(0, ECX), imm(1, n)]), _call(ea + 5, WRAP))
    _function(port, _call(WRAP, LEAF))
    _function(
        port,
        insn(LEAF, "mov", 2, [reg(0, EAX), reg(1, ECX)]),
        insn(LEAF + 2, "add", 3, [reg(0, EAX), imm(1, 1)], read=(True, True)),
    )
    with ParamExtractor(port) as ex:
        yield ex


def test_two_callers_one_wrapper_and_return_binding(graph, tmp_path):
    summary = graph.summarize_function(WRAP, signatures=SPECS)
    assert isinstance(summary, FunctionSummary) and summary.wrapper_target == LEAF
    assert summary.call(WRAP).forwarding == ((0, 0),)
    assert summary.return_value.return_call_ea == WRAP
    result = graph.trace_origin(WRAP, 0, signatures=SPECS)
    assert isinstance(result, OriginResult) and result.complete and not result.is_unique
    assert result.value.reason is UnknownReason.DIVERGENT_PATHS
    assert result.candidates == (Concrete(41), Concrete(72))
    for site, n in ((LEFT + 5, 41), (RIGHT + 5, 72)):
        selected = graph.trace_origin(WRAP, 0, caller_chain=[site], signatures=SPECS)
        assert selected.value == Concrete(n)
        assert graph.trace_return(site, max_depth=2, signatures=SPECS).value == Concrete(n + 1)
        assert graph.trace_return(WRAP, caller_chain=(site,), signatures=SPECS).value == Concrete(n + 1)
    assert graph.trace_origin(WRAP, 0, signatures=SPECS) == result
    for record in (
        summary,
        summary.calls[0],
        summary.return_value,
        result,
        result.paths[0],
        result.paths[0].steps[0],
    ):
        path = tmp_path / "report.json"
        record.export_json(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data == record.to_dict() == json.loads(record.to_json(indent=None))
        assert data["type"] == type(record).__name__ and data["schema_version"] == 1
    assert summary.to_dict()["entries"][0]["index"] == 0
    assert result.to_dict()["paths"][0]["steps"][1]["call_ea"] == hex(LEFT + 5)


def test_override_fields_and_prototypes_are_query_local(graph, port):
    port.set_prototype(WRAP, PROTO)
    port.set_prototype(LEAF, PROTO)
    assert graph.trace_return(LEFT + 5).value == Concrete(42)
    assert graph.summarize_function(WRAP, FASTCALL).is_wrapper
    assert graph.summarize_function(WRAP, CDECL).entries[0].stack_offset == 4
    assert graph.summarize_function(WRAP, num_args=0).entries == ()
    assert graph.summarize_function(LEFT, PrototypeConvention(PROTO)).entries[0].reg == ECX
    overrides = {WRAP: FunctionSpec(CDECL, 1, 0)}
    assert isinstance(graph.trace_return(LEFT + 5, signatures=overrides).value, Unknown)
    selected = graph.trace_return(LEFT + 5, convention=FASTCALL, return_size=4, signatures=overrides)
    assert selected.value == Concrete(42)
    assert overrides[WRAP] == FunctionSpec(CDECL, 1, 0)
    port.set_prototype(LEAF, replace(PROTO, return_size=0, returns_void=True))
    assert isinstance(graph.trace_return(WRAP).value, Unknown)
    assert graph.trace_return(WRAP, return_size=4, caller_chain=[LEFT + 5]).value == Concrete(42)
    port.set_prototype(LEAF, replace(PROTO, guessed=True, return_size=0))
    assert graph.trace_return(LEFT + 5).value == Concrete(42)


def test_closed_session_rejects_new_queries(graph):
    graph.close()
    with pytest.raises(RuntimeError, match="closed"):
        graph.summarize_function(WRAP)
    with pytest.raises(RuntimeError, match="closed"):
        graph.trace_return(WRAP)
    with pytest.raises(RuntimeError, match="closed"):
        graph.trace_origin(WRAP, 0)


def test_nonzero_register_offset_is_not_a_low_byte_return(port):
    result = SimpleNamespace(is_void=lambda: False, is_integral=lambda: True, get_size=lambda: 1)
    loc = SimpleNamespace(is_reg1=lambda: True, regoff=lambda: 1, reg1=lambda: EAX)
    details = SimpleNamespace(rettype=result, retloc=loc)
    assert IdaPortImpl._scalar_return_info(port, details) == (0, False)
    loc.regoff = lambda: 0
    assert IdaPortImpl._scalar_return_info(port, details) == (1, False)
    loc.reg1 = lambda: ECX
    assert IdaPortImpl._scalar_return_info(port, details) == (0, False)


def test_initial_argument_hint_never_applies_to_untyped_parent(graph, port):
    assert not graph.trace_origin(LEFT + 5, 0).complete
    port.set_default_convention("fastcall")
    assert graph.trace_origin(LEFT + 5, 0, max_depth=0).value == Concrete(41)
    assert not graph.trace_origin(WRAP, 0).complete
    assert graph.trace_origin(WRAP, 0, signatures={WRAP: SPECS[WRAP]}).complete
    assert not graph.summarize_function(WRAP).entries
    assert graph.summarize_function(WRAP, MS_X64, 1).layout_failure
    assert not graph.trace_origin(WRAP, 1, signatures=SPECS).complete
    assert not graph.trace_origin(WRAP, 0, signatures=SPECS, caller_chain=(WRAP,)).complete
    assert graph.summarize_function(WRAP + 1).failure.reason is UnknownReason.NO_DEFINITION_FOUND


def test_limits_never_publish_a_partial_answer_as_unique(graph, port):
    for kwargs in (dict(max_depth=0), dict(max_paths=1), dict(max_functions=2)):
        result = graph.trace_origin(WRAP, 0, signatures=SPECS, **kwargs)
        assert result.truncated and not result.complete and not result.is_unique
        assert result.value.reason is UnknownReason.BUDGET_EXCEEDED
        assert result.candidates == (() if "max_depth" in kwargs else (Concrete(41),))
    with ParamExtractor(port, max_arguments=1) as ex:
        assert ex.summarize_function(WRAP, FASTCALL, 2).layout_failure.reason is UnknownReason.BUDGET_EXCEEDED
        assert ex.trace_origin(LEFT + 5, 1, convention=FASTCALL).truncated
    port.set_prototype(WRAP, replace(PROTO, arg_count=999999))
    assert graph.summarize_function(WRAP, num_args=1).layout_failure.reason is UnknownReason.BUDGET_EXCEEDED


@pytest.mark.parametrize("what", ["database", "registry"])
@pytest.mark.parametrize("summary", [False, True])
def test_discard_in_flight_facts_on_revision_change(graph, port, monkeypatch, what, summary):
    def read_and_change(ea):
        if what == "database":
            port.set_memory(0x10, b"v")
        else:
            graph.registry.register(graph.registry.all()[0], priority=-10)
        return PROTO

    monkeypatch.setattr(port, "get_prototype", read_and_change)
    if summary:
        result = graph.summarize_function(WRAP)
        assert result.failure.reason is UnknownReason.ANALYSIS_CHANGED and not result.calls
    else:
        result = graph.trace_return(LEFT + 5)
        assert result.value.reason is UnknownReason.ANALYSIS_CHANGED and not result.paths


def test_bad_extension_cannot_create_a_false_argument(graph, port, monkeypatch):
    class Invalid:
        def slots(self, count, port):
            return [ArgSlot(0, SlotKind.REGISTER, reg=ECX, size=0)]

    assert not graph.trace_origin(LEFT + 5, 0, convention=Invalid(), num_args=1).complete

    def fail(ea):
        raise RuntimeError("adapter detail")

    monkeypatch.setattr(port, "get_prototype", fail)
    assert graph.summarize_function(LEAF).layout_failure.reason is UnknownReason.ADAPTER_ERROR
    assert graph.summarize_function(LEAF, FASTCALL, 1, return_size=4).return_value.arg_index == 0
    monkeypatch.setattr(port, "get_func_start", fail)
    assert graph.summarize_function(LEAF).failure.reason is UnknownReason.INTERNAL_ERROR
    result = graph.trace_origin(WRAP, 0)
    assert not result.complete and "adapter detail" not in result.to_json()


@pytest.mark.parametrize(
    "opts",
    [
        {"max_depth": -1},
        {"max_depth": True},
        {"max_depth": 17},
        {"max_functions": 1025},
        {"max_paths": 0},
        {"max_paths": 4097},
        {"caller_chain": "0x123"},
        {"caller_chain": [1] * 17},
        {"caller_chain": [-1]},
        {"num_args": False},
        {"num_args": 257},
        {"return_size": 3},
        {"signatures": {True: FunctionSpec()}},
        {"signatures": {LEAF: FunctionSpec(num_args=-1)}},
    ],
)
def test_invalid_query_options(graph, opts):
    with pytest.raises(ValueError):
        graph.trace_return(WRAP, **opts)


def test_invalid_targets_and_signatures(graph):
    for index in (None, -1, 256, True):
        with pytest.raises(ValueError):
            graph.trace_origin(WRAP, index)
    for address in (False, -1, (1 << 64) - 1):
        with pytest.raises(ValueError):
            graph.summarize_function(address)
    for params in (dict(signatures=[]), dict(signatures={LEAF: {}}), dict(convention=object()),
                   dict(signatures={LEAF: FunctionSpec(convention="fastcall")})):
        with pytest.raises(TypeError):
            graph.summarize_function(LEAF, **params)
    with pytest.raises(ConventionError, match="fastcal"):
        graph.summarize_function(LEAF, convention="fastcal")
    assert graph.summarize_function(LEAF, convention="fastcall") == graph.summarize_function(LEAF, convention=FASTCALL)


@pytest.mark.parametrize(
    "proto",
    [
        FunctionPrototype("cdecl", (ArgLocation(0, False, stack_offset=0, size=16),)),
        FunctionPrototype("cdecl", (), arg_count=1),
        FunctionPrototype("cdecl", (), is_variadic=True),
        FunctionPrototype("cdecl", (ArgLocation(0, False, stack_offset=0, size=4),)),
    ],
)
def test_incomplete_parameter_area_invalidates_stack_after_call(port, proto):
    _function(
        port,
        insn(LEFT, "push", 2, [imm(0, 42)], written=(False,), implicit_reg_writes=(ESP,)),
        _call(LEFT + 2, WRAP),
        _call(LEFT + 7, LEAF),
    )
    _function(port, insn(WRAP, "mov", 4, [mem_displ(0, ESP, 4), imm(1, 13)]))
    port.set_prototype(WRAP, proto)
    with ParamExtractor(port) as ex:
        result = ex.trace_origin(LEFT + 7, 0, convention=CDECL, num_args=1)
        assert not result.complete and not result.candidates
        assert isinstance(result.value, Unknown)


def test_caller_rejects_conflicting_or_oversized_register_views_even_for_a_prefix(graph, port):
    for declarations in (
        (ArgLocation(0, True, port.register_by_name("ch"), size=4),),
        (ArgLocation(0, True, ECX, size=4), ArgLocation(1, True, ECX, size=4)),
    ):
        port.set_prototype(WRAP, FunctionPrototype("fastcall", declarations))
        assert graph.summarize_function(WRAP).entries[0] is None
        assert not graph.trace_origin(LEFT + 5, 0, num_args=1).complete


def test_explicit_prototype_includes_scalar_return_declaration(graph, port):
    _function(port, insn(LEAF, "mov", 5, [reg(0, EAX), imm(1, 0x12345678)]))
    port.set_prototype(LEAF, PROTO)
    byte = PrototypeConvention(replace(PROTO, return_size=1))
    empty = PrototypeConvention(replace(PROTO, return_size=0, returns_void=True))
    assert graph.trace_return(WRAP, convention=byte).value == Concrete(0x78)
    assert not graph.trace_return(WRAP, convention=empty).complete
    assert graph.trace_return(WRAP, convention=empty, return_size=2).value == Concrete(0x5678)


def test_ms_x64_home_space_is_not_a_stack_argument(port64):
    port64.set_default_convention("ms_x64")
    port64.set_prototype(WRAP, FunctionPrototype("ms_x64", (ArgLocation(0, False, stack_offset=0, size=8),)))
    _function(
        port64,
        insn(LEFT, "sub", 4, [reg(0, ESP, 8), imm(1, 32, 8)], read=(True, True)),
        insn(LEFT + 4, "mov", 4, [mem_displ(0, ESP, 0, 8), imm(1, 42, 8)]),
        _call(LEFT + 8, WRAP),
    )
    with ParamExtractor(port64) as ex:
        assert not ex.trace_origin(LEFT + 8, 0).complete


def test_adapters_and_custom_conventions_fail_independently(graph, port, monkeypatch):
    class Custom:
        @property
        def name(self):
            raise RuntimeError("unavailable name")

        def slots(self, count, port):
            return [ArgSlot(0, SlotKind.REGISTER, reg=ECX, size=4)]

    def unavailable():
        raise RuntimeError("unavailable architecture")

    assert graph.trace_origin(LEFT + 5, 0, convention=Custom()).value == Concrete(41)
    monkeypatch.setattr(port, "pointer_size", unavailable)
    assert graph.summarize_function(WRAP).failure.reason is UnknownReason.ADAPTER_ERROR
    assert not graph.trace_origin(LEFT + 5, 0).complete

"""Plugin lifecycle, data-only selection and extraction through isolated sessions."""

import json
from dataclasses import FrozenInstanceError
from unittest.mock import Mock

import pytest

from idanalysister import CDECL, Concrete, ConventionBuilder, ParamExtractor, Unknown
from idanalysister.config.schema import build_from_config
from idanalysister.extensions import (
    ExtensionPack,
    ExtensionRegistry,
    LocatorSpec,
    Operand,
    OperandKind,
    PostProcessor,
)
from idanalysister.locators.extension_points import NotLocator
from idanalysister.postproc import registry as legacy

from ..conftest import ECX, blocks, imm, insn, reg


class Add(PostProcessor):
    def __init__(self, amount, name="shift"):
        self.amount = amount
        self.name = name

    def process(self, value, port):
        return Concrete(value.value + self.amount)


def layout():
    return ConventionBuilder("one_reg").reg(0, "ecx").build()


def example():
    return ExtensionPack(
        "sample",
        "1.2.0",
        locators=(LocatorSpec("not_reg", NotLocator),),
        postprocessors={"shift": Add},
        conventions={"one_reg": layout},
    )


def config():
    return {
        "num_args": 1,
        "convention": "one_reg",
        "arg_types": {
            "0": {
                "type": "custom",
                "label": "count",
                "postprocessors": [["shift", {"amount": 1, "name": "delta"}], ["hex", {}]],
            }
        },
    }


def test_lookup_and_manifest_are_scoped_and_repeatable(port):
    base = ExtensionRegistry()
    first = base.install(example())
    second = first.without("sample")
    assert base.manifest() == second.manifest()
    data = json.loads(json.dumps(first.manifest()))
    assert data["packs"] == [
        {
            "name": "sample",
            "version": "1.2.0",
            "locators": [{"name": "not_reg", "priority": 0}],
            "postprocessors": ["shift"],
            "conventions": ["one_reg"],
        }
    ]
    assert "mov_reg_reg" in data["builtins"]["locators"]
    assert "cdecl" in data["builtins"]["conventions"]
    assert "hex" in data["builtins"]["postprocessors"]
    data["packs"][0]["locators"].clear()
    assert first.manifest()["packs"][0]["locators"]
    with pytest.raises(KeyError):
        first.without("missing")
    for ext in (base, second):
        with pytest.raises(KeyError):
            ext.convention("one_reg")
        with pytest.raises(KeyError):
            ext.create_postprocessor("shift", amount=2)
        with pytest.raises(KeyError):
            ext.build_from_config(config())
    with pytest.raises(KeyError):
        legacy.create("shift", amount=2)
    assert first.convention("cdecl") is CDECL
    abi, count, types = build_from_config(config(), extensions=first)
    assert count == 1 and abi.slots(count, port)[0].reg == ECX
    assert types[0].label == "count" and types[0].postprocessors.steps[0].name == "delta"
    assert types[0].postprocessors.run(Concrete(8), port).value == "0x9"
    again = first.build_from_config(config())
    assert again[0] is not abi
    assert again[2][0].postprocessors.steps[0] is not types[0].postprocessors.steps[0]


def test_pack_is_detached_from_all_input_containers():
    processors, conventions = {"add": Add}, {"ecx": layout}
    locators = [LocatorSpec("not_reg", NotLocator)]
    group = ExtensionPack(
        "example", "v1", postprocessors=processors, conventions=conventions, locators=locators
    )
    packs = [group]
    ext = ExtensionRegistry(packs)
    for obj in (processors, conventions, locators, packs):
        obj.clear()
    assert ext.packs == (group,)
    assert ext.create_postprocessor("add", amount=1).amount == 1
    assert ext.convention("ecx").name == "one_reg"
    assert isinstance(ext.locator_registry().all()[-1], NotLocator)
    with pytest.raises(TypeError):
        group.postprocessors["add"] = None
    with pytest.raises(TypeError):
        group.conventions["ecx"] = None
    with pytest.raises(FrozenInstanceError):
        ext.packs = ()
    with pytest.raises(FrozenInstanceError):
        group.locators[0].priority = 55


def test_equal_priority_respects_order_and_fresh_instances():
    class First(NotLocator):
        name = "first"

    class Second(NotLocator):
        name = "second"

    a = ExtensionPack("a", "v1", locators=(LocatorSpec("first", First, 1),))
    b = ExtensionPack("b", "v1", locators=(LocatorSpec("second", Second, 1),))
    c = ExtensionPack("c", "v1", locators=(LocatorSpec("not_reg", NotLocator, 9),))
    snap = ExtensionRegistry().install(a).install(b)
    code = insn(0x10, "not", 2, [reg(0, ECX)])
    left = snap.locator_registry()
    assert type(left.match(code)) is First
    assert left.match(code) is not snap.locator_registry().match(code)
    assert type(snap.install(c).locator_registry().match(code)) is NotLocator
    assert type(snap.without("a").locator_registry().match(code)) is Second
    assert type(left.match(code)) is First


def test_failed_priority_comparison_cannot_publish_a_partial_registry():
    active = ExtensionRegistry().locator_registry()
    current, generation = active.all(), active.generation
    with pytest.raises(TypeError):
        active.register(NotLocator(), priority="invalid")
    assert active.all() == current and active.generation == generation
    active.register(NotLocator(), priority=2)
    assert active.generation == generation + 1
    assert isinstance(active.all()[0], NotLocator)


def test_duplicate_factory_entries_in_custom_mapping():
    class Duplicate(dict):
        def items(self):
            return [("format", Add), ("format", Add)]

    with pytest.raises(ValueError, match="duplicate factory"):
        ExtensionPack("bad", "1", postprocessors=Duplicate())


@pytest.mark.parametrize(
    "options",
    [
        {"convention": []},
        {"arg_types": []},
        {"arg_types": {0: []}},
        {"arg_types": {0: {"type": "integer", "label": False}}},
    ],
)
def test_invalid_request_does_not_change_installed_packs(options):
    ext = ExtensionRegistry().install(example())
    before = ext.manifest()
    with pytest.raises(ValueError):
        ext.build_from_config(options)
    assert before == ext.manifest()


@pytest.mark.parametrize("key", ["int", "hex", "wide_string", "c_string", "struct_field"])
def test_processors_do_not_override_builtins(key):
    with pytest.raises(ValueError, match="duplicate postprocessor"):
        ExtensionRegistry().install(ExtensionPack("bad", "1", postprocessors={key: Add}))


def test_configuration_uses_only_snapshot_builtins_even_if_global_factories_are_replaced(monkeypatch, port):
    monkeypatch.setattr(legacy, "_REGISTRY", dict(legacy._REGISTRY))

    def global_factory(**kwargs):
        return Add(9)

    scoped = ExtensionRegistry()
    legacy.register_postprocessor("c_string", global_factory)
    legacy.register_postprocessor("wide_string", global_factory)
    legacy.register_postprocessor("int", global_factory)
    legacy.register_postprocessor("hex", global_factory)
    legacy.register_postprocessor("shift", global_factory)
    options = {
        "arg_types": {
            0: {"type": "integer", "hex": True},
            1: {"type": "c_string", "max_len": 2},
            2: {"type": "wide_string", "max_len": 2},
            3: {"type": "custom", "postprocessors": [["hex", {}]]},
        },
    }
    port.set_memory(0x5000, b"A\x00")
    port.set_memory(0x6000, b"B\x00\x00\x00")
    for ext in (scoped, ExtensionRegistry()):
        types = ext.build_from_config(options)[2]
        assert types[0].postprocessors.run(Concrete(10), port).value == "0xa"
        assert types[1].postprocessors.run(Concrete(0x5000), port).value == "A"
        assert types[2].postprocessors.run(Concrete(0x6000), port).value == "B"
        assert types[3].postprocessors.run(Concrete(10), port).value == "0xa"
        with pytest.raises(KeyError):
            ext.create_postprocessor("shift")
    unscoped = build_from_config(options)[2]
    assert unscoped[0].postprocessors.run(Concrete(10), port).value == 28
    assert legacy.create("shift").amount == 9


@pytest.mark.parametrize(
    "pack",
    [
        ExtensionPack("sample", "2.0.0"),
        ExtensionPack("other", "1", conventions={"one_reg": layout}),
        ExtensionPack("other", "1", conventions={"fastcall": layout}),
        ExtensionPack("other", "1", postprocessors={"shift": Add}),
        ExtensionPack("other", "1", locators=(LocatorSpec("not_reg", NotLocator),)),
        ExtensionPack("other", "1", locators=(LocatorSpec("mov_reg_reg", NotLocator),)),
    ],
)
def test_declared_names_reject_collisions_without_partial_install(pack):
    before = ExtensionRegistry().install(example())
    snapshot = before.manifest()
    with pytest.raises(ValueError, match="duplicate"):
        before.install(pack)
    assert snapshot == before.manifest()


@pytest.mark.parametrize(
    "make",
    [
        lambda: ExtensionPack("", "1"),
        lambda: ExtensionPack("name", ""),
        lambda: ExtensionPack("bad\x00name", "1"),
        lambda: ExtensionPack("name", " " * 2),
        lambda: ExtensionPack("name", "1", postprocessors={"": Add}),
        lambda: ExtensionPack("name", "1", postprocessors=[]),
        lambda: ExtensionPack("name", "1", conventions={"layout": object()}),
        lambda: ExtensionPack("name", "1", locators=(NotLocator(),)),
        lambda: ExtensionPack("name", "1", locators=(LocatorSpec("x", NotLocator),) * 2),
        lambda: LocatorSpec("x", None),
        lambda: LocatorSpec("x", NotLocator, True),
        lambda: LocatorSpec("x", NotLocator, 1 << 31),
        lambda: ExtensionRegistry([None]),
        lambda: ExtensionRegistry().install(None),
        lambda: build_from_config({}, extensions={"bad": None}),
        lambda: ExtensionRegistry().build_from_config({"extensions": ["some.module"]}),
    ],
)
def test_invalid_declarations_and_lookups(make):
    with pytest.raises((ValueError, TypeError)):
        make()


@pytest.mark.parametrize("steps", [None, {}, ["x"], [["step"]], [["step", 1]], [[5, {}]], [["step", {42: 5}]]])
def test_malformed_chain_is_rejected_before_any_factory_call(steps):
    processor = Mock()
    ext = ExtensionRegistry().install(ExtensionPack("lib", "1", postprocessors={"step": processor}))
    if type(steps) is list:
        steps.insert(0, ["step", {}])
    with pytest.raises(ValueError):
        ext.build_from_config({"arg_types": {0: {"type": "custom", "postprocessors": steps}}})
    processor.assert_not_called()


@pytest.mark.parametrize("error", [None, RuntimeError("private factory state")])
def test_failures_are_local_and_do_not_disclose_constructor_arguments(error):
    bad = Mock(side_effect=error, return_value=object())
    previous = ExtensionRegistry().install(example())
    registry = previous.install(
        ExtensionPack(
            "invalid",
            "1",
            locators=(LocatorSpec("bad", bad),),
            postprocessors={"bad": bad},
            conventions={"bad": bad},
        )
    )
    registry.manifest()
    bad.assert_not_called()
    for build in (
        registry.locator_registry,
        lambda: registry.convention("bad"),
        lambda: registry.create_postprocessor("bad", param="private config"),
    ):
        with pytest.raises(ValueError if error else TypeError) as exc:
            build()
        assert "private" not in str(exc.value)
    assert registry.without("invalid").manifest() == previous.manifest()
    assert registry.create_postprocessor("shift", amount=2).amount == 2
    assert previous.locator_registry().all()[-1].name == "not_reg"


def test_wrong_locator_name_or_missing_module_reference_fails_closed():
    bad = ExtensionRegistry().install(ExtensionPack("demo", "1", locators=(LocatorSpec("alias", NotLocator),)))
    with pytest.raises(ValueError, match="locator name"):
        bad.locator_registry()
    with pytest.raises(KeyError):
        bad.build_from_config(
            {"arg_types": {0: {"type": "custom", "postprocessors": [["some.module.load", {}]]}}}
        )


def test_end_to_end_association_between_snapshot_and_extractor(port):
    target, site = 0x2000, 0x1007
    port.add_instructions(
        [
            insn(0x1000, "mov", 5, [reg(0, ECX), imm(1, 1)]),
            insn(0x1005, "not", 2, [reg(0, ECX)], read=(True,)),
            insn(site, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,)),
        ]
    )
    port.set_function(0x1000, site + 5, blocks((0x1000, site + 5)))
    port.set_function(target, target + 1)
    ext = ExtensionRegistry().install(example())
    with (
        ParamExtractor(port=port, extensions=ext) as first,
        ParamExtractor(port=port, extensions=ext) as second,
    ):
        before = first.build_from_config(config())
        assert first.extensions is ext and first.registry is not second.registry
        assert first.registry.all()[-1] is not second.registry.all()[-1]
        result = first.extract_call(site, target, *before, trace=True).argument(0)
        assert result.raw_value == Concrete(0xFFFFFFFE)
        assert result.processed_value.value == "0xffffffff"
        report = second.extract_batch([target], *second.build_from_config(config()))
        assert report.call_sites[0].argument(0).processed_value == result.processed_value
        with ParamExtractor(port=port, extensions=ext.without("sample")) as clean:
            assert isinstance(clean.extract_call(site, target, layout(), 1).argument(0).raw_value, Unknown)
            with pytest.raises(KeyError):
                clean.build_from_config(config())
        assert first.extract_call(site, target, *before).argument(0).raw_value == result.raw_value
    with pytest.raises(ValueError):
        ParamExtractor(port=port, extensions=ext, registry=ext.locator_registry())
    with pytest.raises(TypeError):
        ParamExtractor(port=port, extensions=example())

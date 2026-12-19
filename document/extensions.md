# Reusing analysis extensions

[简体中文](extensions.zh-CN.md) · [User manual](user_manual.md)

Use an `ExtensionPack` for the instruction locators, calling conventions and post-processors you want to share across scripts. Install it into an `ExtensionRegistry` and pass the resulting snapshot to each extractor. This keeps a project's choices local to the sessions that use it.

## Run a complete example offline

Use Python 3.13+ with the package installed. The synthetic x86 caller loads 7 into ECX, counts its three set bits and passes the result in ECX. The example adds a locator for the 32-bit register form of POPCNT, a one-argument convention and a processor for display units. The raw argument stays numeric. The displayed value is `3 bits`.

```python
from idanalysister import Concrete, ConventionBuilder, ParamExtractor, ValueKind
from idanalysister.extensions import (
    ExtensionPack, ExtensionRegistry, Instruction, Locator, LocatorOutcome,
    LocatorSpec, Operand, OperandKind, PostProcessor,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo


class PopCount(Locator):
    name = "demo.popcnt32"

    def matches(self, instr):
        return (
            instr.mnem == "popcnt"
            and len(instr.operands) == 2
            and all(op.kind is OperandKind.REG and op.dtype_size == 4 for op in instr.operands)
        )

    def extract(self, instr, dest_operand, ctx):
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        src = instr.operands[1]
        prior = ctx.resolve_register(src.reg, instr.ea, src.dtype_size)
        if isinstance(prior, Concrete) and type(prior.value) is int:
            return LocatorOutcome.resolved(Concrete((prior.value & 0xffffffff).bit_count()))
        return LocatorOutcome.not_applicable()


class FormatCount(PostProcessor):
    def __init__(self, unit):
        if unit not in ("bits", "flags"):
            raise ValueError("unsupported unit")
        self.unit = unit

    def process(self, value, port):
        if isinstance(value, Concrete) and type(value.value) is int:
            return Concrete(f"{value.value} {self.unit}", ValueKind.STRING)
        return value


def count_abi():
    return ConventionBuilder("count_abi").reg(0, "ecx", size=4).build()


pack = ExtensionPack(
    "counts", "1.0",
    locators=(LocatorSpec(PopCount.name, PopCount),),
    conventions={"count_abi": count_abi},
    postprocessors={"format_count": FormatCount},
)
base = ExtensionRegistry()
snapshot = base.install(pack)
request = {
    "convention": "count_abi",
    "num_args": 1,
    "arg_types": {"0": {"type": "custom", "postprocessors": [["format_count", {"unit": "bits"}]]}},
}

port = FakeIdaPort(pointer_size=4)
ecx = port.register_by_name("ecx")
dst = Operand(OperandKind.REG, 0, reg=ecx, dtype_size=4)
src = Operand(OperandKind.REG, 1, reg=ecx, dtype_size=4)
seven = Operand(OperandKind.IMMEDIATE, 1, imm_value=7, dtype_size=4)
target = Operand(OperandKind.NEAR, 0, addr=0x2000)
port.add_instructions([
    Instruction(0x1000, "mov", 1, 5, (dst, seven), (True, False), (False, True)),
    Instruction(0x1005, "popcnt", 2, 4, (dst, src), (True, False), (False, True)),
    Instruction(0x1009, "call", 3, 5, (target,), (False,), (True,), is_control_transfer=True),
])
port.set_function(0x1000, 0x100e, (BasicBlockInfo(0x1000, 0x100e, (), ()),))
port.set_function(0x2000, 0x2001)
with ParamExtractor(port=port, extensions=snapshot) as ex:
    abi, count, specs = ex.build_from_config(request)
    result = ex.extract_call(0x1009, convention=abi, num_args=count, arg_types=specs, trace=True)
    arg = result.argument(0)
    assert arg.raw_value == Concrete(3)
    assert arg.processed_value.value == "3 bits"
    print(arg.processed_value.value)

assert snapshot.without("counts").manifest() == base.manifest()
assert snapshot.manifest()["packs"][0]["version"] == "1.0"
```

In IDA, omit the `FakeIdaPort` fixture, construct `ParamExtractor(extensions=snapshot)` and pass the address of a matching call. Use `ex.build_from_config(request)` so that the location and interpretation rules come from the same snapshot as the instruction handlers. The returned triple also works with `extract_calls`, `start_batch` and `extract_batch`.

## Registration and lifetime

| Operation | Contract |
|---|---|
| `ExtensionPack(name, version, *, locators=(), postprocessors={}, conventions={})` | Copies the declarations. Pass a sequence of `LocatorSpec` objects and mappings of names to Python factories. |
| `ExtensionRegistry()` | Starts with the built-in locators, processors and conventions. |
| `new = old.install(pack)` | Validates names and rejects collisions before publishing a new snapshot. Save the returned value. |
| `new = old.without("counts")` | Removes one exact pack name. Unknown names raise `KeyError`. Existing extractors keep their original snapshots. |
| `snapshot.manifest()` | Returns a detached, JSON-compatible dictionary with the built-ins, pack names, versions, declared names and locator priorities. Factory objects and processor options are excluded. |
| `snapshot.locator_registry()` | Constructs a fresh dispatch table for a session. An exception during construction discards the incomplete table. |
| `snapshot.convention(name)` | Returns a built-in template or calls a registered zero-argument factory that produces a `CallingConvention`. |
| `snapshot.create_postprocessor(name, **options)` | Passes keyword options to the selected factory. It must return a `PostProcessor`, which may be a `ContextProcessor` for sibling arguments. |
| `snapshot.build_from_config(request)` | Equivalent to `build_from_config(request, extensions=snapshot)`. Explicit snapshots ignore legacy process-global processor registrations, even replacements for built-ins. |

Names are case-sensitive. Use 1–64 ASCII characters, beginning with a letter and continuing with letters, digits, dots, underscores or hyphens. Version labels may also start with a digit and contain plus signs. The version identifies the pack for inspection. Installing another version under the same name requires removing the original from the new snapshot first. Locator, processor and convention names have separate namespaces. Each includes the respective built-ins.

A `LocatorSpec(name, factory, priority=0)` calls a zero-argument factory for each session. Its `Locator.name` must match the declaration. Higher signed 32-bit integer priorities run first. Ties keep registration order, with built-ins registered first. Match the precise instruction shape, including width. The first matching locator owns the instruction. Returning `LocatorOutcome.not_applicable()` from `extract` does not dispatch to a second locator. The example only defines backward recovery. For forward tracking, the default `apply_forward` conservatively invalidates written registers. Implement forward behavior separately if the instruction semantics are known.

## Trust, failures and migration

- With tracing enabled, custom locators and processors add the assumptions `custom_locator` and `custom_processor` when used. The example uses the default balanced mode. In strict mode a value that depends on such a step is withheld. Check `arg.assumptions` and `arg.candidates` for the original observations.
- Only install trusted Python factories. A data file may select registered names and supply options. The parser never imports modules from names in the data. With an explicit snapshot, an `extensions` key in the request raises `ValueError`. Validate option types and bounds inside your factories.
- Installation checks declarations without running the custom factories. Constructors run when creating a session or resolving a configuration. Use fresh, side-effect-free instances. The registry cannot undo external effects or isolate state you deliberately share through a closure or singleton.
- A duplicate name raises `ValueError`. A missing lookup raises `KeyError`. A failed constructor raises `ValueError` with the selected name. A factory returning the wrong kind of object raises `TypeError`. A processor that fails during evaluation leaves that argument unknown. Inspect the trace to find the failed step.
- Existing calls using `registry=`, `ex.registry.register(...)` or `register_postprocessor(...)` remain available. Pass one of `registry=` and `extensions=` to the extractor. Without an explicit snapshot, configuration parsing preserves global processor lookup. The standalone legacy `ArgTypeSpec.c_string`, `wide_string` and `integer` constructors also use that global registry. Use a snapshot and its configuration builder for isolation.
- For typed inputs and sibling-aware processors, see [Data types](types.md). For register pairs and floating locations, see [Argument layouts](abi.md).

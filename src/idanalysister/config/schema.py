"""Build `CallingConvention` + `ArgTypeSpec` objects from a plain `dict`,
so most analysis tasks can be expressed as data instead of code:

    config = {
        "convention": "fastcall",
        "num_args": 3,
        "arg_types": {
            1: {"type": "c_string"},
            2: {"type": "integer", "hex": True},
        },
    }
    convention, num_args, arg_types = build_from_config(config)
    report = extractor.extract_calls(func_ea, convention, num_args, arg_types)

A custom convention is expressed as:

    {"convention": {"custom": [
        {"index": 0, "reg": "rcx"},
        {"index": 1, "stack_offset": 0x28, "entry_stack_offset": 0x30, "size": 4},
        {"index": 2, "stack_push": 0},
    ]}}

No YAML dependency is taken here — load YAML/JSON yourself and pass the
resulting plain `dict`; this module only interprets that structure.
"""

from __future__ import annotations

from idanalysister.config.data import parse_type
from idanalysister.conventions.base import CallingConvention
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.templates import by_name
from idanalysister.core.ida_types import ArgPart
from idanalysister.errors import ConventionError
from idanalysister.extensions import ExtensionRegistry
from idanalysister.postproc.base import PostProcessorChain
from idanalysister.postproc.registry import create
from idanalysister.typespec.argtype import ArgTypeSpec


def _nonnegative_int(value, field: str) -> int:
    # JSON object keys are strings. Avoid int() on arbitrary inputs, which
    # silently turns a fractional argument index into another argument.
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError(f"{field} must be a non-negative integer, got {value!r}")
    return value


def _part(entry: dict) -> ArgPart:
    if not isinstance(entry, dict) or set(entry) not in (
        {"offset", "size", "reg"},
        {"offset", "size", "stack_offset"},
    ):
        raise ValueError("expected an argument part with offset, size and one register or stack offset")
    if "reg" in entry:
        if type(entry["reg"]) is not str or not entry["reg"].strip():
            raise ValueError("expected a register name")
        return ArgPart(entry["offset"], entry["size"], reg_name=entry["reg"])
    return ArgPart(entry["offset"], entry["size"], stack_offset=entry["stack_offset"])


def _build_convention(spec, extensions: ExtensionRegistry | None) -> CallingConvention:
    if isinstance(spec, str):
        return by_name(spec) if extensions is None else extensions.convention(spec)
    if isinstance(spec, dict) and "custom" in spec:
        if not isinstance(spec["custom"], (list, tuple)):
            raise ValueError("custom must be a list of argument slots")
        builder = ConventionBuilder(spec.get("name", "custom"))
        seen = set()
        for entry in spec["custom"]:
            if (
                not isinstance(entry, dict)
                or len({"reg", "stack_offset", "stack_push", "parts"} & entry.keys()) != 1
            ):
                raise ValueError(f"expected exactly one custom slot location: {entry!r}")
            index = _nonnegative_int(entry.get("index"), "index")
            if index in seen:
                raise ValueError(f"duplicate custom slot for argument {index}")
            seen.add(index)
            size = entry.get("size")
            offset = entry.get("entry_stack_offset")
            floating = entry.get("floating", False)
            if type(floating) is not bool:
                raise ValueError("floating must be a boolean")
            try:
                if "parts" in entry:
                    parts = entry["parts"]
                    if (
                        size is not None
                        or offset is not None
                        or not isinstance(parts, (list, tuple))
                        or not 2 <= len(parts) <= 16
                    ):
                        raise ValueError("split arguments require a list of individually sized parts")
                    builder.split(index, *(_part(part) for part in parts), floating=floating)
                elif "reg" in entry:
                    if offset is not None:
                        raise ValueError("entry_stack_offset cannot be used on a register")
                    builder.reg(index, entry["reg"], size=size, floating=floating)
                elif "stack_offset" in entry:
                    builder.stack_offset(
                        index, entry["stack_offset"], entry_stack_offset=offset, size=size, floating=floating
                    )
                else:
                    position = _nonnegative_int(entry["stack_push"], "stack_push")
                    builder.stack_push(index, position, entry_stack_offset=offset, size=size, floating=floating)
            except ConventionError as exc:
                raise ValueError(str(exc)) from exc
        return builder.build()
    raise ValueError(f"unrecognized convention spec: {spec!r}")


def _build_arg_type(
    index: int, spec: dict, num_args: int | None, extensions: ExtensionRegistry | None
) -> ArgTypeSpec:
    kind = spec.get("type")
    processor = create if extensions is None else extensions.create_postprocessor
    label = spec.get("label")
    if label is not None and type(label) is not str:
        raise ValueError(f"label must be text or null for argument {index}")
    if kind in ("c_string", "wide_string"):
        max_len = _nonnegative_int(spec.get("max_len", 4096), "max_len")
        return ArgTypeSpec(index, PostProcessorChain([processor(kind, max_len=max_len)]), label, kind)
    if kind == "integer" and "size" not in spec:
        if "signed" in spec:
            raise ValueError("integer signedness requires an explicit byte size")
        hex_format = spec.get("hex", False)
        if not isinstance(hex_format, bool):
            raise ValueError(f"hex must be a boolean for argument {index}")
        steps = [processor("int")]
        if hex_format:
            steps.append(processor("hex"))
        return ArgTypeSpec(index, PostProcessorChain(steps), label, kind)
    if kind == "custom":
        entries = spec.get("postprocessors", [])
        if not isinstance(entries, (list, tuple)) or any(
            not isinstance(entry, (list, tuple))
            or len(entry) != 2
            or type(entry[0]) is not str
            or not isinstance(entry[1], dict)
            or any(type(option) is not str for option in entry[1])
            for entry in entries
        ):
            raise ValueError(f"expected [name, options] processor pairs for argument {index}")
        steps = [processor(name, **params) for name, params in entries]
        return ArgTypeSpec.custom(index, *steps, label=label)
    params = dict(spec)
    params.pop("label", None)
    limits = {key: params.pop(key) for key in ("max_depth", "max_bytes", "max_elements") if key in params}
    data_type = parse_type(params, index, num_args)
    if kind == "buffer":
        limits.setdefault("max_bytes", data_type.max_length)
    return ArgTypeSpec.typed(index, data_type, label=label, **limits)


def build_from_config(
    config: dict, *, extensions: ExtensionRegistry | None = None
) -> tuple[CallingConvention | None, int | None, dict[int, ArgTypeSpec]]:
    """Returns `(convention, num_args, arg_types)`, each ready to pass to
    `api.facade.ParamExtractor.extract_calls`. `convention` is `None` if
    `config` doesn't specify one (letting the extractor fall back to
    prototype inference / the platform's default); `num_args` is `None` if
    unspecified. An explicit `None` (YAML/JSON `null`) counts as unspecified.

    An explicit extension snapshot isolates conventions and all processor
    lookups from the historical process-global registry. Configuration data
    cannot install extensions or import code.
    """
    if not isinstance(config, dict):
        raise ValueError("expected a configuration dictionary")
    if "schema_version" in config or config.get("type") == "AnalysisConfig":
        from idanalysister.config.portable import unwrap_config

        config = unwrap_config(config)
        if extensions is None:
            extensions = ExtensionRegistry()
    if extensions is not None and not isinstance(extensions, ExtensionRegistry):
        raise TypeError("extensions must be an ExtensionRegistry")
    if extensions is not None and "extensions" in config:
        raise ValueError("install extensions in Python before parsing the configuration")
    spec = config.get("convention")
    convention = None if spec is None else _build_convention(spec, extensions)
    num_args = config.get("num_args")
    if num_args is not None:
        num_args = _nonnegative_int(num_args, "num_args")
    arg_types_cfg = config.get("arg_types")
    if arg_types_cfg is None:
        return convention, num_args, {}
    if not isinstance(arg_types_cfg, dict):
        raise ValueError("arg_types must map argument indices to type specifications")
    arg_types = {}
    for key, type_spec in arg_types_cfg.items():
        index = _nonnegative_int(key, "argument index")
        if num_args is not None and index >= num_args:
            raise ValueError(f"argument type index {index} exceeds the declared argument count")
        if index in arg_types:
            raise ValueError(f"duplicate argument type for index {index}")
        if not isinstance(type_spec, dict):
            raise ValueError(f"invalid argument type spec for index {index}")
        arg_types[index] = _build_arg_type(index, type_spec, num_args, extensions)
    return convention, num_args, arg_types

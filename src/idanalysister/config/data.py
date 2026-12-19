"""Plain-data descriptions of nested DataType objects. No imports or expressions in the input."""

from __future__ import annotations

from idanalysister.typespec.data import MAX_DEPTH, MAX_ELEMENTS, DataType


def _labels(values: dict) -> dict[int, str]:
    if not isinstance(values, dict) or len(values) > MAX_ELEMENTS:
        raise ValueError("expected a bounded label dictionary")
    labels = {}
    for key, value in values.items():
        if type(key) is str and key.isascii() and key.removeprefix("-").isdecimal():
            key = int(key)
        if type(key) is not int or key in labels:
            raise ValueError("expected unique integer label keys")
        labels[key] = value
    return labels


_FACTORIES = {
    "integer": DataType.integer,
    "float": DataType.floating,
    "enum": DataType.enum,
    "flags": DataType.flags,
    "array": DataType.array,
    "struct": DataType.struct,
    "pointer": DataType.pointer,
    "string": DataType.string,
    "buffer": DataType.buffer,
    "named": DataType.named,
}


def parse_type(spec: dict, index: int, count: int | None) -> DataType:
    """Check size and depth while parsing so even cyclic dictionaries terminate."""
    remaining = MAX_ELEMENTS * 2

    def parse(node: dict, depth: int) -> DataType:
        nonlocal remaining
        remaining -= 1
        if depth > MAX_DEPTH or remaining < 0:
            raise ValueError("type declaration too deep or large")
        if not isinstance(node, dict) or type(node.get("type")) is not str:
            raise ValueError("expected a type dictionary")
        params = dict(node)
        kind = params.pop("type")
        if kind not in _FACTORIES:
            raise ValueError(f"unrecognized argument type {kind!r}")
        if kind == "array":
            params["element"] = parse(params.get("element"), depth + 1)
        elif kind == "pointer":
            params["target"] = parse(params.get("target"), depth + 1)
        elif kind == "struct":
            fields = params.get("fields")
            if not isinstance(fields, dict) or len(fields) > MAX_ELEMENTS:
                raise ValueError("expected a bounded field dictionary")
            layout = {}
            for name, field in fields.items():
                if not isinstance(field, dict) or "offset" not in field:
                    raise ValueError("expected a field with a byte offset")
                child = dict(field)
                offset = child.pop("offset")
                layout[name] = offset, parse(child, depth + 1)
            params["fields"] = layout
        elif kind in ("enum", "flags"):
            params["values"] = _labels(params.get("values"))
            remaining -= len(params["values"])
            if remaining < 0:
                raise ValueError("too many labels in type declaration")
        try:
            result = _FACTORIES[kind](**params)
        except TypeError as exc:
            raise ValueError(f"invalid fields for {kind}") from exc
        if kind == "buffer":
            if index == result.length_from_arg or (count is not None and result.length_from_arg >= count):
                raise ValueError("buffer length must refer to a different argument in this call")
        return result

    return parse(spec, 0)

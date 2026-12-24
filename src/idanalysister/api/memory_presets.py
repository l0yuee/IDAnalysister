"""Portable, declarative output summaries. Only built-in ABIs and byte literals."""

from __future__ import annotations

from dataclasses import asdict

from idanalysister.api.reading import _dict, _list
from idanalysister.config.portable import check_architecture
from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.memory.model import MemoryEffect, MemorySummary


def encode_summary(summary: MemorySummary, architecture: str) -> dict:
    if type(summary) is not MemorySummary:
        raise TypeError("expected a MemorySummary")
    abi = next((k for k, v in BUILTIN_TEMPLATES.items() if v is summary.convention), "Auto")
    if summary.convention is not None and abi == "Auto":
        raise ValueError("memory presets require a built-in ABI")
    check_architecture(architecture, abi)
    effects = []
    for item in summary.effects:
        data = asdict(item)
        if item.data is not None:
            data["data"] = item.data.hex()
        effects.append(data)
    return dict(abi=abi, effects=effects, num_args=summary.num_args, name=summary.name,
                returns_arg=summary.returns_arg, stack_cleanup=summary.stack_cleanup)


def decode_summary(data: dict, architecture: str) -> MemorySummary:
    if set(_dict(data)) - {"effects", "abi", "num_args", "name", "returns_arg", "stack_cleanup"}:
        raise ValueError("unexpected memory preset field")
    abi = data.get("abi", "Auto")
    if type(abi) is not str or (abi != "Auto" and abi not in BUILTIN_TEMPLATES):
        raise ValueError("unsupported memory preset ABI")
    check_architecture(architecture, abi)
    effects = []
    try:
        for item in _list(data["effects"], 64):
            effect = _dict(item).copy()
            payload = effect.get("data")
            if payload is not None:
                if type(payload) is not str or len(payload) > 2 * (1 << 20) or len(payload) % 2:
                    raise ValueError("expected hexadecimal replacement bytes")
                effect["data"] = bytes.fromhex(payload)
                if effect["data"].hex() != payload.lower():
                    raise ValueError("expected hexadecimal replacement bytes")
            effects.append(MemoryEffect(**effect))
        return MemorySummary(tuple(effects), BUILTIN_TEMPLATES.get(abi), data.get("num_args"),
                             data.get("name", ""), data.get("returns_arg"), data.get("stack_cleanup"))
    except (KeyError, TypeError) as error:
        raise ValueError("invalid memory summary declaration") from error

"""Non-executing preview of IDA target lists, shared by scripts and the plugin."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.adapters.ida_operand_decode import undecorated

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor


@dataclass(frozen=True, slots=True)
class TargetChoice:
    token: str
    status: str
    address: int | None = None
    matches: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return dict(token=self.token, status=self.status, address=None if self.address is None else hex(self.address),
                    matches=list(self.matches))


@dataclass(frozen=True, slots=True)
class TargetPreview:
    choices: tuple[TargetChoice, ...]

    @property
    def valid(self) -> bool:
        return bool(self.choices) and all(c.status in ("resolved", "duplicate") for c in self.choices)

    @property
    def addresses(self) -> tuple[int, ...]:
        return tuple(c.address for c in self.choices if c.status == "resolved")

    def require(self) -> tuple[int, ...]:
        """Reject the entire request on ambiguity. Only duplicates may be skipped."""
        if not self.valid:
            bad = [f"{c.token!r} {c.status}" + (f" ({', '.join(c.matches)})" if c.matches else "")
                   for c in self.choices if c.status not in ("resolved", "duplicate")]
            raise ValueError("Expected names or hexadecimal addresses. Use name: or 0x. " +
                             ("; ".join(bad[:10]) if bad else "No targets."))
        return self.addresses

    def to_dict(self) -> dict:
        return dict(valid=self.valid, addresses=list(map(hex, self.addresses)),
                    choices=[c.to_dict() for c in self.choices])


def _aliases(name):
    base = name.removeprefix("__imp_")
    return {name, base, base.removeprefix("_"), base.removeprefix("."), undecorated(name)}


def _search(port, names):
    # A real database can contain many names. Scan the table once for all tokens.
    result = {n: [] for n in names}
    lookup = getattr(port, "name_matches", None)
    if names and lookup:
        for ea, spelling in lookup(set(names)):
            for key in _aliases(spelling):
                if key in result:
                    result[key].append((ea, spelling))
    return result


def _lookup(port, name, index):
    options = index[name]
    if not options:
        ea = port.address_of_name(name)
        if ea is not None:
            return ea, (), "resolved"
        hints = tuple(port.names_like(name))
        same = tuple(s for s in hints if name in _aliases(s))
        return None, (same or hints)[:5], "ambiguous" if len(same) > 1 else "missing"
    # Exact names have priority over shorthand. Different stack byte counts
    # cannot be treated as the same signature. A slot and its own stub may
    # be the same logical import; follow the adapter's choice in that case.
    options = [(ea, s) for ea, s in options if s == name] or options
    choices = tuple(f"{s} ({ea:#x})" for ea, s in options[:8])
    if len({ea for ea, _ in options}) == 1:
        return options[0][0], choices, "resolved"
    if (len({s for _, s in options}) == len(options)
            and len({s.removeprefix("__imp_") for _, s in options}) == 1):
        ea = port.address_of_name(name)
        if any(value == ea for value, _ in options):
            return ea, choices, "resolved"
    return None, choices, "ambiguous"


def preview_targets(extractor: ParamExtractor, inputs: int | str | Iterable[int | str]) -> TargetPreview:
    """Resolve before starting work. Prefix hex-like names with name: and addresses with 0x."""
    revision = extractor._sync_database()
    items = inputs.split(",") if isinstance(inputs, str) else ([inputs] if isinstance(inputs, int) else inputs)
    tokens = []
    names = set()
    for item in items:
        if len(tokens) >= 65536:
            raise ValueError("too many targets")
        if type(item) is int:
            item = hex(item) if item >= 0 else ""
        if type(item) is not str:
            raise TypeError("expected addresses or names")
        token = item.strip()
        force = token.startswith("name:")
        name = token[5:] if force else token
        explicit = not force and token.lower().startswith("0x")
        valid = bool(name.strip()) and len(token) <= 4096 and "\x00" not in token
        if valid and (force or not explicit):
            names.add(name)
        tokens.append((token, name, force, explicit, valid))
    port = extractor.port
    index = _search(port, names)
    resolved = {}
    result, seen = [], set()
    for token, name, force, explicit, valid in tokens:
        ea, hints, status = None, (), "invalid"
        if valid:
            digits = name[2:] if explicit else name
            numeric = not force and re.fullmatch("[0-9a-fA-F]+", digits)
            if not explicit:
                if name not in resolved:
                    if numeric and not index[name] and getattr(port, "name_matches", None):
                        # Pure hexadecimal input is common in large IDA batches.
                        # Its possible symbolic collisions have already been indexed.
                        resolved[name] = (None, (), "missing")
                    else:
                        resolved[name] = _lookup(port, name, index)
                ea, hints, status = resolved[name]
            if numeric:
                if explicit or status == "missing":
                    ea, hints, status = int(digits, 16), (), "resolved"
                else:
                    ea, hints, status = None, (f"name:{name}", f"0x{name}"), "ambiguous"
        if ea is not None:
            if type(ea) is not int or not 0 <= ea < 2**64 - 1:
                status, ea = "invalid", None
            elif ea in seen:
                status = "duplicate"
            else:
                seen.add(ea)
        result.append(TargetChoice(token, status, ea, hints))
    if extractor._sync_database() != revision:
        raise ValueError("database changed during target preview")
    return TargetPreview(tuple(result))

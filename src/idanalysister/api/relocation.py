"""Rebase only fields with known address semantics for one binary image."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from idanalysister.api.checkpoints import SiteKey
from idanalysister.api.fingerprints import label
from idanalysister.api.results import ArgumentResult, CallSiteResult
from idanalysister.core.bitslice import origins_of, with_origins
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import EvidenceStep, describe
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind, ValueLattice
from idanalysister.typespec import AggregateValue
from idanalysister.typespec.data import bounded

# Only addresses in the engine's specific diagnostic and expression forms
# are relocatable. User text, register displacements, masks and literals
# can also contain hexadecimal numbers and must compare verbatim.
_EA = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})")
_RETURN = re.compile(
    r"(?:sext(?:8|16|32|64))?(?P<opening>\({0,8})ret\((?P<ea>0x[0-9a-f]{1,16})\)"
    r"(?P<closing>(?:(?: >> [0-9]{1,3}| & 0x[0-9a-f]{1,32})?\)){0,8})"
)
_STEP_TOKEN = re.compile(
    r"ret\((?P<ea>0x[0-9a-f]{1,16})\)|arg[0-9]+|0x[0-9a-f]+|-?[0-9]+"
    r"|(?:[sz]ext(?:8|16|32|64))?\(|\)| (?:>>|[-+^&|*]) "
)
_MESSAGES = {
    UnknownReason.MEMORY_READ_FAILED: r"cannot read [0-9]+ byte\(s\) at @",
    UnknownReason.NO_DEFINITION_FOUND: (
        r"reg[0-9]+ undefined on entry before @|no reaching memory write before @"
        r"|(?:caller-saved register|stack below the stack pointer) is destroyed by the call at @"
        r"|the stack pointer moved by an unknown amount at @; nothing was written here since"
        r"|unknown stack position at the call at @"
    ),
    UnknownReason.MUTATED_MEMORY_CONTENT: r"address of this local was taken; the call at @ may have changed it",
    UnknownReason.ADAPTER_ERROR: r"failed to decode (?:push at )?@",
    UnknownReason.INDIRECT_CONTROL_FLOW: r"missing predecessor of @",
    UnknownReason.BUDGET_EXCEEDED: (
        r"(?:push scan (?:at|before)|block limit before) @"
        r"|step limit (?:reading [0-9]+ byte\(s\) at|scanning|interpreting|resolving (?:reg[0-9]+|memory) before) @"
    ),
    UnknownReason.UNSUPPORTED_INSTRUCTION: r"[a-z0-9.]+ at @(?: changes the register as a side effect| wrote this slot)?",
    UnknownReason.UNSUPPORTED_OPERAND_SHAPE: (
        r"narrow push at @|argument slot is put together from several writes, one of them at @"
        r"|[a-z0-9.]+ at @(?: writes only bits \[[0-9]+, [0-9]+\) of the tracked register"
        r"| overwrites only part of the queried location| writes to an address that may alias the queried location)?"
    ),
    UnknownReason.DIVERGENT_PATHS: (
        r"unresolved incoming address before @"
        r"|[a-z0-9.]+ at @(?: depends on incoming flags|: condition not statically evaluable| loads from memory)"
    ),
    UnknownReason.LOOP_NON_CONVERGENT: r"[a-z0-9.]+ at @ depends on its own result",
}
_DIAGNOSTICS = {key: re.compile(template.replace("@", _EA.pattern)) for key, template in _MESSAGES.items()}


@dataclass(frozen=True, slots=True)
class BuildIdentity:
    """Stable module key and exact binary ID, plus optional image extent in bytes."""

    module: str
    build_id: str
    image_base: int
    image_size: int | None = None

    def __post_init__(self):
        label(self.module, required=True)
        label(self.build_id, required=True)
        bounded(self.image_base, "image_base", 0, (1 << 64) - 2)
        if self.image_size is not None:
            bounded(self.image_size, "image_size", 1, (1 << 64) - self.image_base)

    def same_image(self, other: BuildIdentity) -> bool:
        return self.module == other.module and self.build_id == other.build_id and (
            self.image_size is None or other.image_size is None or self.image_size == other.image_size
        )

    def contains(self, address: int) -> bool:
        return 0 <= self.image_base <= address < (1 << 64) - 1 and (
            self.image_size is None or address < self.image_base + self.image_size
        )

    def project(self, address: int, other: BuildIdentity) -> int | None:
        if not self.same_image(other) or not self.contains(address):
            return None
        moved = other.image_base + address - self.image_base
        return moved if other.contains(moved) else None

    def project_site(self, key: SiteKey, other: BuildIdentity) -> SiteKey | None:
        target, call = (self.project(ea, other) for ea in key)
        return None if target is None or call is None else (target, call)

    def to_dict(self) -> dict:
        return dict(module=self.module, build_id=self.build_id, image_base=hex(self.image_base),
                    image_size=None if self.image_size is None else hex(self.image_size))


class Relocation:
    """Align typed values and structured provenance before comparing evidence."""

    def __init__(self, origin: BuildIdentity, destination: BuildIdentity):
        self.origin = origin
        self.destination = destination

    def _address(self, address: int | None) -> int | None:
        if address is None:
            return None
        moved = self.origin.project(address, self.destination)
        return address if moved is None else moved

    def _diagnostic(self, reason: UnknownReason, detail: str) -> str:
        pattern = _DIAGNOSTICS.get(reason)
        if pattern is None or len(detail) > 256 or not pattern.fullmatch(detail):
            return detail
        return _EA.sub(lambda m: hex(self._address(int(m[0], 16))), detail, count=1)

    def _expression(self, expression: str, calls: set[int]) -> str:
        """Translate references only inside a bounded formula and to recorded calls."""
        if "ret(" not in expression or len(expression) > 512:
            return expression
        cursor = depth = 0
        need_operand = True
        pieces = []
        while cursor < len(expression):
            token = _STEP_TOKEN.match(expression, cursor)
            if not token:
                return expression
            part = token[0]
            if part.endswith("(") and need_operand:
                depth += 1
            elif part == ")" and depth and not need_operand:
                depth -= 1
            elif part.startswith(" ") and depth and not need_operand:
                need_operand = True
            elif need_operand and part != ")" and not part.startswith(" "):
                if token["ea"]:
                    address = int(token["ea"], 16)
                    if address not in calls:
                        return expression
                    part = f"ret({self._address(address):#x})"
                need_operand = False
            else:
                return expression
            cursor = token.end()
            pieces.append(part)
        return expression if depth or need_operand else "".join(pieces)

    def _description(self, text: str) -> str:
        name, separator, detail = text.partition(": ")
        reason = UnknownReason.__members__.get(name)
        return name + separator + self._diagnostic(reason, detail) if separator and reason else text

    def _event(self, event: EvidenceStep, returns: dict) -> EvidenceStep:
        detail = event.detail
        if event.kind == "memory" and _EA.fullmatch(detail):
            detail = hex(self._address(int(detail, 16)))
        elif event.kind in ("stop", "limit", "error", "raw", "computed", "return_stop"):
            detail = self._description(detail)
        elif event.kind == "return_summary":
            detail = returns.get((event.ea, event.address, detail), detail)
        elif event.kind == "hexrays_fallback" and detail.count(" -> ") == 1:
            detail = " -> ".join(map(self._description, detail.split(" -> ")))
        return replace(event, ea=self._address(event.ea), address=self._address(event.address), detail=detail)

    def _value(self, value: ValueLattice, depth: int = 0, *, validated: bool = False) -> ValueLattice:
        if depth > 64:
            raise ValueError("memory value is too deeply nested")
        if type(value) is MemoryRef:
            return MemoryRef(self._address(value.addr), self._value(value.value, depth + 1))
        if type(value) is Concrete:
            moved = value
            if value.kind is ValueKind.POINTER and type(value.value) is int and value.value != 0:
                moved = Concrete(self._address(value.value), ValueKind.POINTER)
            if value.kind is ValueKind.AGGREGATE and type(value.value) is AggregateValue:
                obj = value.value
                # Validate the whole input once, before expanding shared subtrees.
                if not validated:
                    obj.as_tuple()
                fields = tuple((key, self._value(part, depth + 1, validated=True)) for key, part in obj.items)
                moved = Concrete(AggregateValue(obj.kind, fields), ValueKind.AGGREGATE)
            if value.from_memory is not None:
                return with_origins(moved, tuple(self._address(addr) for addr in origins_of(value)))
            return moved
        if type(value) is Unknown:
            return replace(value, detail=self._diagnostic(value.reason, value.detail))
        if type(value) is Symbolic and (match := _RETURN.fullmatch(value.expr)):
            if len(match["opening"]) == match["closing"].count(")"):
                start, end = match.span("ea")
                moved = self._address(int(match["ea"], 16))
                return Symbolic(f"{value.expr[:start]}{moved:#x}{value.expr[end:]}")
        return value

    def _argument(self, arg: ArgumentResult) -> ArgumentResult:
        result = arg.return_trace
        returns = {}
        if result is not None:
            calls = {step.call_ea for step in result.steps}
            steps = []
            for step in result.steps:
                moved = replace(
                    step, call_ea=self._address(step.call_ea), func_ea=self._address(step.func_ea),
                    arguments=tuple(map(self._value, step.arguments)), value=self._value(step.value),
                    return_sites=tuple(map(self._address, step.return_sites)),
                    expression=self._expression(step.expression, calls),
                )
                key = step.call_ea, step.func_ea, f"{step.expression} -> {describe(step.value)}"
                returns[key] = f"{moved.expression} -> {describe(moved.value)}"
                steps.append(moved)
            result = replace(result, original=self._value(result.original), value=self._value(result.value),
                             steps=tuple(steps))
        trace = arg.trace
        if trace is not None:
            trace = replace(
                trace,
                evidence=tuple(self._event(event, returns) for event in trace.evidence),
                candidates=tuple(replace(c, value=self._value(c.value), origins=tuple(map(self._address, c.origins)))
                                 for c in trace.candidates),
            )
        pair = arg.comparison
        if pair is not None:
            pair = replace(pair, raw=self._value(pair.raw), hexrays=self._value(pair.hexrays))
        return replace(arg, raw_value=self._value(arg.raw_value), processed_value=self._value(arg.processed_value),
                       trace=trace, comparison=pair, return_trace=result)

    def align(self, site: CallSiteResult) -> CallSiteResult:
        if self.origin.image_base == self.destination.image_base or not self.origin.same_image(self.destination):
            return site
        return replace(site, call_ea=self._address(site.call_ea), func_ea=self._address(site.func_ea),
                       caller_ea=self._address(site.caller_ea), arguments=tuple(map(self._argument, site.arguments)))

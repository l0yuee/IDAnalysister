"""Queryable control-flow graph for one function.

Wraps `adapters.ida_port.IdaPort.get_flowchart_blocks` (itself a thin
wrapper over `ida_gdl.FlowChart`) into a structure the backward resolver and
forward engine can traverse without touching `ida_*` directly.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from idanalysister.core.ida_types import BasicBlockInfo

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


@dataclass(frozen=True)
class CfgModel:
    func_ea: int
    blocks: tuple[BasicBlockInfo, ...]

    def __post_init__(self):
        by_start = {b.start_ea: b for b in self.blocks}
        object.__setattr__(self, "_by_start", by_start)
        object.__setattr__(self, "_starts", sorted(by_start))
        object.__setattr__(self, "_after", {})

    def is_empty(self) -> bool:
        return not self.blocks

    def block_containing(self, ea: int) -> BasicBlockInfo | None:
        starts: list[int] = self._starts  # type: ignore[attr-defined]
        position = bisect_right(starts, ea) - 1
        if position < 0:
            return None
        block = self._by_start[starts[position]]  # type: ignore[attr-defined]
        return block if ea < block.end_ea else None

    def block_at(self, start: int) -> BasicBlockInfo | None:
        """The block that starts at `start` — which may be an empty one, as
        IDA creates for a jump out of the function, and so contain nothing."""
        return self._by_start.get(start)  # type: ignore[attr-defined]

    def predecessors(self, block: BasicBlockInfo) -> tuple[BasicBlockInfo, ...]:
        by_start: dict[int, BasicBlockInfo] = self._by_start  # type: ignore[attr-defined]
        return tuple(by_start[s] for s in block.pred_starts if s in by_start)

    def successors(self, block: BasicBlockInfo) -> tuple[BasicBlockInfo, ...]:
        by_start: dict[int, BasicBlockInfo] = self._by_start  # type: ignore[attr-defined]
        return tuple(by_start[s] for s in block.succ_starts if s in by_start)

    @cached_property
    def cyclic_starts(self) -> frozenset[int]:
        """Loop members, in linear space even for many consecutive diamonds.

        Kosaraju's second pass follows incoming edges in decreasing finish
        order. Include unreachable components and one-block self-loops.
        """
        seen: set[int] = set()
        cyclic: set[int] = set()
        for start in self.reverse_postorder(*self.blocks):
            if start in seen:
                continue
            root = self.block_at(start)
            component = {start}
            pending = [root]
            while pending:
                for pred in self.predecessors(pending.pop()):
                    if pred.start_ea not in seen and pred.start_ea not in component:
                        component.add(pred.start_ea)
                        pending.append(pred)
            seen.update(component)
            if len(component) > 1 or start in root.succ_starts:
                cyclic.update(component)
        return frozenset(cyclic)

    def blocks_after(self, start: int) -> frozenset[int]:
        """Start addresses of the blocks reachable from the end of block
        `start` — including itself, if it is in a loop."""
        known: dict[int, frozenset[int]] = self._after  # type: ignore[attr-defined]
        if start not in known:
            seen: set[int] = set()
            pending = [start]
            while pending:
                block = self.block_at(pending.pop())
                for successor in self.successors(block) if block is not None else ():
                    if successor.start_ea not in seen:
                        seen.add(successor.start_ea)
                        pending.append(successor.start_ea)
            known[start] = frozenset(seen)
        return known[start]

    def reverse_postorder(self, *roots: BasicBlockInfo) -> dict[int, int]:
        """Position of each block reachable from `roots` in an order that,
        loops aside, puts every block after all of its predecessors."""
        postorder: list[int] = []
        seen: set[int] = set()
        # Last root first: the finished list is read backward.
        for root in reversed(roots):
            if root.start_ea in seen:
                continue
            seen.add(root.start_ea)
            stack = [(root, iter(self.successors(root)))]
            while stack:
                block, successors = stack[-1]
                successor = next((s for s in successors if s.start_ea not in seen), None)
                if successor is None:
                    postorder.append(block.start_ea)
                    stack.pop()
                else:
                    seen.add(successor.start_ea)
                    stack.append((successor, iter(self.successors(successor))))
        return {start: position for position, start in enumerate(reversed(postorder))}


def build_cfg(port: "IdaPort", func_ea: int) -> CfgModel:
    blocks = port.get_flowchart_blocks(func_ea)
    return CfgModel(func_ea=func_ea, blocks=blocks)

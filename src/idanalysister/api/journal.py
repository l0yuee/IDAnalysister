"""Immutable, single-target checkpoint parts and an atomically published index."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter_ns

from idanalysister.api.checkpoints import Checkpoint, _digest, _token, encoded, load_checkpoint
from idanalysister.api.reading import _ea, _list, _number, load_document
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import BatchReport


@dataclass(frozen=True)
class Part:
    target: int
    first: int
    last: int
    count: int
    checksum: str

    def to_list(self) -> list:
        return [hex(self.target), hex(self.first), hex(self.last), self.count, self.checksum]


@dataclass
class Timings:
    read_ns: int = 0
    validation_ns: int = 0
    evaluate_ns: int = 0
    save_ns: int = 0
    loaded_parts: int = 0
    saves: int = 0

    def read(self, path: Path) -> dict:
        start = perf_counter_ns()
        try:
            return load_document(path)
        finally:
            self.read_ns += perf_counter_ns() - start


def _safe(path: Path) -> Path:
    if path.is_symlink() or path.is_junction():
        raise ValueError("checkpoint path must not be a link")
    return path


def _file(path: Path, checksum: str) -> Path:
    directory = _safe(path.with_name(path.name + ".parts"))
    # Keep file names short on Windows. Validation still requires the full digest.
    return _safe(directory / (checksum[:32] + ".json"))


def _write(path: Path, data: dict) -> None:
    with _atomic_output(_safe(path)) as stream:
        stream.write(encoded(data) + "\n")


def write_part(path: Path, snapshot: Checkpoint) -> Part:
    report, = snapshot.report.reports
    sites = report.call_sites
    data = snapshot.to_dict()
    token = data["checksum"]
    destination = _file(path, token)
    destination.parent.mkdir(exist_ok=True)
    # Replacing the same content also repairs a truncated part on recomputation.
    _write(destination, data)
    return Part(report.func_ea, sites[0].call_ea, sites[-1].call_ea, len(sites), token)


def publish(path: Path, header: Checkpoint, parts: list[Part], costs: dict[int, int]) -> None:
    if sum(part.count for part in parts) > 1_000_000:
        raise ValueError("too many checkpoint rows")
    data = dict(type="ChunkedCheckpoint", schema_version=1, header=header.to_dict(),
                parts=[part.to_list() for part in parts], site_ns={hex(ea): ns for ea, ns in costs.items()})
    data["checksum"] = _digest(data)
    _write(path, data)


def header_for(block: Checkpoint) -> Checkpoint:
    """The index and each part must describe the exact same analysis snapshot."""
    return Checkpoint(block.database, block.profile, block.settings, block.revision,
                      {}, {}, {}, BatchReport((), ()))


class Journal:
    """Validate the small index first. Read and validate payloads only on demand."""

    def __init__(self, path: Path, times: Timings):
        self.path = path
        self.times = times
        data = times.read(_safe(path))
        start = perf_counter_ns()
        try:
            if (data.get("type") != "ChunkedCheckpoint" or type(data.get("schema_version")) is not int
                    or data["schema_version"] != 1 or _token(data.pop("checksum", None)) != _digest(data)):
                raise ValueError("invalid checkpoint index")
            if type(data.get("header")) is not dict or type(data.get("site_ns")) is not dict:
                raise ValueError("invalid checkpoint header")
            self.header = load_checkpoint(data["header"])
            if self.header != header_for(self.header):
                raise ValueError("unexpected data in checkpoint header")
            self.costs = {_ea(ea): _number(ns) for ea, ns in data["site_ns"].items()}
            self.parts: dict[int, list[Part]] = {}
            self.count = 0
            for row in _list(data.get("parts")):
                if len(_list(row, 5)) != 5:
                    raise ValueError("malformed checkpoint block")
                part = Part(_ea(row[0]), _ea(row[1]), _ea(row[2]), _number(row[3]), _token(row[4]))
                group = self.parts.setdefault(part.target, [])
                if (not 1 <= part.count <= 4096 or part.first > part.last
                        or group and group[-1].last >= part.first):
                    raise ValueError("unordered checkpoint blocks")
                group.append(part)
                self.count += part.count
            if self.count > 1_000_000:
                raise ValueError("too many checkpoint rows")
        finally:
            times.validation_ns += perf_counter_ns() - start

    def find(self, target: int, ea: int) -> Part | None:
        parts = self.parts.get(target, ())
        slot = bisect_right(parts, ea, key=lambda part: part.first) - 1
        return parts[slot] if slot >= 0 and ea <= parts[slot].last else None

    def read(self, part: Part) -> Checkpoint:
        data = self.times.read(_file(self.path, part.checksum))
        start = perf_counter_ns()
        try:
            if data.get("checksum") != part.checksum:
                raise ValueError("checkpoint part changed")
            block = load_checkpoint(data)
            if (self.header != header_for(block) or len(block.report.reports) != 1
                    or block.report.requested_targets != (part.target,) or block.report.failures):
                raise ValueError("checkpoint block belongs to a different snapshot")
            report, = block.report.reports
            sites = report.call_sites
            if (report.func_ea != part.target or len(sites) != part.count or sites[0].call_ea != part.first
                    or sites[-1].call_ea != part.last
                    or any(a.call_ea >= b.call_ea for a, b in zip(sites, sites[1:]))):
                raise ValueError("checkpoint block does not match its index")
            self.times.loaded_parts += 1
            return block
        finally:
            self.times.validation_ns += perf_counter_ns() - start

    def validate(self) -> None:
        for group in self.parts.values():
            for part in group:
                self.read(part)

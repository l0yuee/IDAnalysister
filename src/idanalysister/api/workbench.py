"""Local review history. The file stores data, never executable processors or IDB edits."""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from types import MappingProxyType
from typing import Self

from idanalysister.api.analysis import _by_address
from idanalysister.api.batch import BatchTarget
from idanalysister.api.builds import BuildComparison, BuildIdentity, SiteFingerprint, compare_builds
from idanalysister.api.comparison import EngineComparison
from idanalysister.api.memory_presets import decode_summary, encode_summary
from idanalysister.api.reading import (
    MAX_FILE_BYTES, Report, _dict, _ea, _flag, _hex, _list, _number, _optional, _text, load_document, read_report,
)
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import ArgumentResult, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.api.returns import ReturnStep, ReturnTrace
from idanalysister.api.review import compare_site
from idanalysister.api.review_tasks import ReviewCause, causes, positions
from idanalysister.config.portable import check_architecture
from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.core.evidence import ArgumentTrace, Candidate
from idanalysister.core.values import Concrete, MemoryRef
from idanalysister.memory.model import MemorySummary
from idanalysister.typespec import AggregateValue

SESSION_VERSION = 2
DECISIONS = ("pending", "confirmed", "rejected", "needs_review")
type SiteKey = tuple[int, int]
type Position = tuple[int, int, int | None]
type Request = tuple[str, int, dict[str, str]]

_CHILDREN = {
    BatchReport: ("reports",), ExtractionReport: ("call_sites",), CallSiteResult: ("arguments",),
    ArgumentResult: ("raw_value", "processed_value", "trace", "comparison", "return_trace"),
    ArgumentTrace: ("candidates",), Candidate: ("value",), MemoryRef: ("value",),
    EngineComparison: ("raw", "hexrays"), ReturnTrace: ("value", "steps"), ReturnStep: ("arguments", "value"),
    AggregateValue: ("items",),
}


def _freeze(obj, depth=0):
    """Detach mutable data at the boundary. Share unchanged immutable sites with the original report."""
    if depth > 96:
        raise ValueError("review payload too deeply nested")
    cls = type(obj)
    if cls is tuple:
        copy = tuple(_freeze(v, depth + 1) for v in obj)
        return obj if all(a is b for a, b in zip(copy, obj)) else copy
    if cls is Concrete:
        data = obj.value
        if type(data) is bytearray:
            return replace(obj, value=bytes(data))
        if type(data) is AggregateValue:
            aggregate = _freeze(data, depth + 1)
            return obj if aggregate is data else replace(obj, value=aggregate)
        if data is not None and type(data) not in (bool, int, float, str, bytes):
            raise TypeError("review sessions require portable scalar or aggregate values")
        return obj
    if cls not in _CHILDREN:
        return obj
    changes = {}
    for name in _CHILDREN[cls]:
        original = getattr(obj, name)
        value = _freeze(original, depth + 1)
        if value is not original:
            changes[name] = value
    return replace(obj, **changes) if changes else obj


def _address(number):
    if type(number) is not int or not 0 <= number < 2**64 - 1:
        raise ValueError("invalid address")
    return number


def _options(data):
    if type(data) not in (dict, MappingProxyType):
        raise ValueError("invalid review options")
    return {_text(key): _text(value) for key, value in data.items()}


def _site_key(site):
    return site.func_ea, site.call_ea


def _key_data(key):
    if type(key) is not tuple or len(key) != 3:
        raise ValueError("expected a target, call and argument index")
    return [hex(_address(key[0])), hex(_address(key[1])), _optional(_number, key[2])]


def _read_key(data):
    target, call, index = _list(data, 3)
    return _ea(target), _ea(call), _optional(_number, index)


def _build(data):
    source = _dict(data)
    size = source.get("image_size")
    return BuildIdentity(source["module"], source["build_id"], _ea(source["image_base"]),
                         None if size is None else _hex(size, 65))


def _revision(token: str | None):
    if token is not None and (not _text(token).strip() or len(token) > 1024):
        raise ValueError("invalid revision identifier")
    return token


@dataclass(frozen=True)
class SignaturePreset:
    """A portable built-in UI signature for one target. No arbitrary constructors."""

    func_ea: int
    abi: str = "Auto"
    count: int | None = None
    types: str = ""
    return_size: int | None = None

    def __post_init__(self):
        _address(self.func_ea)
        if _text(self.abi) != "Auto" and self.abi not in BUILTIN_TEMPLATES:
            raise ValueError("unknown preset convention")
        if self.count is None and self.abi != "Auto":
            raise ValueError("explicit convention requires argument count")
        if self.count is not None and _number(self.count) > 65536:
            raise ValueError("preset exceeds argument limit")
        _text(self.types)
        if self.return_size is not None and _number(self.return_size) not in (0, 1, 2, 4, 8):
            raise ValueError("expected a return width in bytes or zero for void")
        self.as_target()

    def as_spec(self):
        from idanalysister.interproc.models import FunctionSpec

        return FunctionSpec(BUILTIN_TEMPLATES.get(self.abi), self.count, self.return_size)

    def as_target(self) -> BatchTarget:
        from idanalysister.ui.models import types

        return BatchTarget(self.func_ea, BUILTIN_TEMPLATES.get(self.abi), self.count,
                           types(self.types, self.count) or None)

    def to_dict(self):
        return dict(func_ea=hex(self.func_ea), abi=self.abi, count=self.count, types=self.types,
                    return_size=self.return_size)


@dataclass(frozen=True)
class ReviewNote:
    """An analyst's original decision is retained even if later evidence differs."""

    key: Position
    decision: str
    comment: str
    tags: tuple[str, ...]
    snapshot: int
    transferred: bool = False

    def __post_init__(self):
        _key_data(self.key)
        if _text(self.decision) not in DECISIONS:
            raise ValueError("unknown review decision")
        if len(_text(self.comment)) > 65536:
            raise ValueError("comment too long")
        if type(self.tags) is not tuple or len(self.tags) > 128 or any(not 1 <= len(_text(t)) <= 128 for t in self.tags):
            raise ValueError("invalid review tags")
        _number(self.snapshot)
        _flag(self.transferred)

    def to_dict(self):
        return dict(key=_key_data(self.key), decision=self.decision, comment=self.comment,
                    tags=list(self.tags), snapshot=self.snapshot, transferred=self.transferred)


def _read_note(n):
    return ReviewNote(_read_key(n["key"]), n["decision"], n["comment"], tuple(_list(n["tags"], 128)),
                      n["snapshot"], n["transferred"])


@dataclass(frozen=True, slots=True)
class NoteRevision:
    """Append-only audit entry. Undo events identify the exact withdrawn note."""

    action: str
    note: ReviewNote
    source: tuple[str, str | None, Position, int] | None = None

    def to_dict(self):
        source = None
        if self.source:
            db, build, key, snapshot = self.source
            source = [db, build, _key_data(key), snapshot]
        return dict(action=self.action, note=self.note.to_dict(), source=source)


@dataclass(frozen=True, slots=True)
class NoteTransfer:
    source: ReviewNote
    destination: Position
    status: str
    existing: ReviewNote | None


@dataclass(frozen=True)
class ReviewSnapshot:
    report: Report
    request: Request | None = None
    filters: dict[str, str] = field(default_factory=dict)
    visible: tuple[SiteKey, ...] | None = None
    position: Position | None = None
    parent: int | None = None
    build: BuildIdentity | None = None
    fingerprints: tuple[tuple[SiteKey, SiteFingerprint], ...] = ()
    revision_id: str | None = None

    @cached_property
    def sites(self) -> Mapping[SiteKey, CallSiteResult]:
        return MappingProxyType(_by_address(self.report.call_sites))

    @cached_property
    def profiles(self) -> dict:
        targets = self.report.reports if isinstance(self.report, BatchReport) else (self.report,)
        return MappingProxyType({t.func_ea: t.scope.configuration if t.scope and t.scope.source != "unknown" else None
                                 for t in targets})

    @property
    def selection(self) -> Report:
        if self.visible is None:
            return self.report
        return self.report._with_sites(tuple(self.sites[k] for k in self.visible), "saved selection")

    def check(self, key):
        _key_data(key)
        site = self.sites.get(key[:2])
        if site is None or (key[2] is not None and site.argument(key[2]) is None):
            raise ValueError("unknown review position")

    def __post_init__(self):
        _revision(self.revision_id)
        if type(self.report) not in (BatchReport, ExtractionReport):
            raise TypeError("expected a call report")
        if self.request is not None:
            mode, ea, data = self.request
            if mode not in ("call", "function", "batch"):
                raise ValueError("invalid saved request")
            _address(ea)
            if data.get("analysis", "balanced") not in ("balanced", "strict", "exploratory"):
                raise ValueError("invalid analysis policy")
            object.__setattr__(self, "request", (mode, ea, MappingProxyType(_options(data))))
        object.__setattr__(self, "filters", MappingProxyType(_options(self.filters)))
        if self.build is not None and type(self.build) is not BuildIdentity:
            raise TypeError("expected build identity")
        if type(self.fingerprints) is not tuple or (self.fingerprints and self.build is None):
            raise ValueError("missing build identity")
        seen = set()
        for key, fp in self.fingerprints:
            if (type(key) is not tuple or len(key) != 2 or any(type(ea) is not int for ea in key)
                    or key not in self.sites or key in seen or type(fp) is not SiteFingerprint):
                raise ValueError("invalid or duplicate call fingerprint")
            seen.add(key)
        if self.visible is not None:
            keys = set(self.visible)
            if self.visible != tuple(key for key in self.sites if key in keys):
                raise ValueError("saved selection must follow report order")
        if self.position is not None:
            self.check(self.position)
            if self.visible is not None and self.position[:2] not in self.visible:
                raise ValueError("position outside selection")

    def to_dict(self):
        return dict(
            report=self.report.to_dict(), filters=self.filters.copy(), parent=self.parent,
            request=None if self.request is None else [self.request[0], hex(self.request[1]), self.request[2].copy()],
            position=None if self.position is None else _key_data(self.position),
            visible=None if self.visible is None else [[hex(a), hex(b)] for a, b in self.visible],
            build=None if self.build is None else self.build.to_dict(),
            fingerprints=[[hex(a), hex(b), fp.to_dict()] for (a, b), fp in self.fingerprints],
            revision_id=self.revision_id,
        )


class ReviewSession:
    """One history per database identity. Opening a foreign history grants read-only views."""

    def __init__(self, database_id: str, *, architecture: str = "unknown"):
        if not _text(database_id).strip() or len(database_id) > 1024:
            raise ValueError("set a nonempty local database identifier")
        if architecture not in ("unknown", "x86", "x86_64", "aarch64"):
            raise ValueError("unknown architecture")
        self.database_id = database_id
        self.architecture = architecture
        self._frames: list[ReviewSnapshot] = []
        self._notes: dict[Position, ReviewNote] = {}
        self._note_history: list[NoteRevision] = []
        self._undo: list[tuple[ReviewNote, ReviewNote | None]] = []
        self._presets: dict[int, SignaturePreset] = {}
        self._prior_presets: list[tuple[int, SignaturePreset | None]] = []
        self._summaries: dict[int, MemorySummary] = {}
        self._cursor = -1
        self._readonly = False
        self._live_revision = None

    @property
    def readonly(self) -> bool:
        return self._readonly or (self._cursor >= 0 and self._live_revision != self.current.revision_id)

    @property
    def current(self) -> ReviewSnapshot:
        if self._cursor < 0:
            raise ValueError("no saved report")
        return self._frames[self._cursor]

    @property
    def cursor(self) -> int:
        return self._cursor

    @property
    def history(self) -> tuple[ReviewSnapshot, ...]:
        return tuple(self._frames)

    @property
    def notes(self) -> tuple[ReviewNote, ...]:
        return tuple(self._notes.values())

    @property
    def note_history(self) -> tuple[NoteRevision, ...]:
        return tuple(self._note_history)

    def queue(self, *, status: str | None = None, tag: str | None = None,
              report: Report | None = None) -> tuple[Position, ...]:
        """Current tasks in priority order. Completed decisions leave the default queue."""
        return positions(self, self.current.selection if report is None else report, status, tag)

    def causes(self, *, report: Report | None = None) -> tuple[ReviewCause, ...]:
        """One task may contribute to several groups, such as a limit and a helper."""
        return causes(self, self.current.selection if report is None else report)

    def next_pending(self, after: Position | None = None, *, tag: str | None = None,
                     report: Report | None = None) -> Position | None:
        keys = self.queue(tag=tag, report=report)
        if after is not None:
            self.current.check(after)
            if after in keys:
                return keys[(keys.index(after) + 1) % len(keys)]
        return keys[0] if keys else None

    @property
    def presets(self) -> tuple[SignaturePreset, ...]:
        return tuple(self._presets.values())

    def _writable(self):
        if self.readonly:
            raise ValueError("read-only history from another database or revision")

    def record(self, report: Report, *, request: Request | None = None,
               revision_id: str | None = None) -> ReviewSnapshot:
        # New analysis of the same database may start from an old snapshot.
        # It appends a child and never grants write access to the old frame.
        if self._readonly or revision_id is None:
            self._writable()
        if request:
            request = request[0], request[1], _options(request[2])
        frame = ReviewSnapshot(_freeze(report), request, parent=self._cursor if self._cursor >= 0 else None,
                               revision_id=self._live_revision if revision_id is None else revision_id)
        self._live_revision = frame.revision_id
        self._frames.append(frame)
        self._cursor = len(self._frames) - 1
        return frame

    def select(self, visible: Report | None = None, *, filters: dict[str, str] | None = None,
               position: Position | None = None) -> None:
        """Preserve the displayed subset and focused argument before drilling down."""
        self._writable()
        frame = self.current
        keys = None
        if visible is not None and visible is not frame.report:
            if any(frame.sites.get(_site_key(s)) is not s for s in visible.call_sites):
                raise ValueError("selection belongs to a different snapshot")
            keys = tuple(_site_key(s) for s in visible.call_sites)
        self._frames[self._cursor] = replace(frame, filters=_options({} if filters is None else filters),
                                             visible=keys, position=position)

    def visit(self, index: int) -> ReviewSnapshot:
        if _number(index) >= len(self._frames):
            raise ValueError("missing history entry")
        self._cursor = index
        return self.current

    def back(self) -> ReviewSnapshot:
        if self.current.parent is None:
            raise ValueError("no earlier report")
        return self.visit(self.current.parent)

    def compare(self, earlier: int | None = None):
        index = self.current.parent if earlier is None else earlier
        if index is None or _number(index) >= len(self._frames):
            raise ValueError("no comparable report")
        return self._frames[index].report.diff_evidence(self.current.report)

    def set_build(self, build: BuildIdentity, fingerprints: Mapping[SiteKey, SiteFingerprint] | None = None) -> None:
        """Attach image identity and optional contextual hints to this snapshot only."""
        self._writable()
        if type(build) is not BuildIdentity or (fingerprints is not None and not isinstance(fingerprints, Mapping)):
            raise TypeError("expected a build identity and optional fingerprint mapping")
        rows = tuple(fingerprints.items()) if fingerprints is not None else ()
        current = self.current
        updated = replace(current, build=build, fingerprints=rows)
        if current.build is not None and current.build != build:
            # A reassignment must not rewrite the image behind existing notes.
            self._frames.append(replace(updated, parent=self.cursor))
            self._cursor = len(self._frames) - 1
        else:
            self._frames[self._cursor] = updated

    def compare_build(self, previous: ReviewSession, *, max_candidates: int = 16) -> BuildComparison:
        """Match the current snapshots offline. Only accepted pairs appear in the mapping."""
        old, new = previous.current, self.current
        if old.build is None or new.build is None:
            raise ValueError("capture build context on both reports before comparing")
        if self.architecture != previous.architecture and "unknown" not in (self.architecture, previous.architecture):
            raise ValueError("incompatible architectures")
        return compare_builds(old.report, new.report, before_build=old.build, after_build=new.build,
                              before_fingerprints=dict(old.fingerprints), after_fingerprints=dict(new.fingerprints),
                              max_candidates=max_candidates)

    def annotate(self, func_ea: int, call_ea: int, arg_index: int | None = None, *, decision: str = "pending",
                 comment: str = "", tags: tuple[str, ...] = ()) -> ReviewNote:
        self._writable()
        key = (func_ea, call_ea, arg_index)
        self.current.check(key)
        note = ReviewNote(key, decision, comment, tags, self._cursor)
        self._apply_note(NoteRevision("annotate", note))
        return note

    def _apply_note(self, event: NoteRevision):
        note = event.note
        self._frames[note.snapshot].check(note.key)
        if event.action == "undo":
            if not self._undo or self._undo[-1][0] != note or event.source is not None:
                raise ValueError("inconsistent note undo")
            _, previous = self._undo.pop()
            if previous is None:
                del self._notes[note.key]
            else:
                self._notes[note.key] = previous
        elif event.action in ("annotate", "transfer"):
            if ((event.action == "transfer") != note.transferred or
                    (event.source is not None and not note.transferred)
                    or (event.action == "transfer" and note.key in self._notes)):
                raise ValueError("invalid note origin")
            if event.source is not None:
                db, build, key, _ = event.source
                if (not db.strip() or len(db) > 1024 or key[2] != note.key[2]
                        or build is not None and (not build.strip() or len(build) > 1024)):
                    raise ValueError("inconsistent transfer origin")
            self._undo.append((note, self._notes.get(note.key)))
            self._notes[note.key] = note
        else:
            raise ValueError("unknown note event")
        self._note_history.append(event)

    def undo_note(self) -> bool:
        """Withdraw the last decision without removing its evidence or edit history."""
        self._writable()
        if not self._undo:
            return False
        self._apply_note(NoteRevision("undo", self._undo[-1][0]))
        return True

    def note(self, func_ea: int, call_ea: int, arg_index: int | None = None) -> ReviewNote | None:
        return self._notes.get((func_ea, call_ea, arg_index))

    def status(self, func_ea: int, call_ea: int, arg_index: int | None = None) -> str:
        key = func_ea, call_ea, arg_index
        note = self._notes.get(key)
        if key[:2] not in self.current.sites:
            return "uncovered"
        site = self.current.sites[key[:2]]
        if arg_index is not None and site.argument(arg_index) is None:
            return "uncovered"
        if note is None:
            return "pending"
        if note.transferred:
            return "needs_review"
        if note.snapshot == self.cursor:
            return note.decision
        parent = self._frames[note.snapshot]
        if parent.revision_id != self.current.revision_id:
            return "needs_review"
        before, after = parent.build, self.current.build
        if before is not None or after is not None:
            if before is None or after is None or before.project_site(key[:2], after) != key[:2]:
                return "needs_review"
        profile = self.current.profiles.get(func_ea)
        if (profile is None or profile != parent.profiles.get(func_ea)
                or any(item.endswith("=opaque") for item in profile[-1])):
            return "needs_review"
        delta = compare_site(parent.sites[key[:2]], site)
        if delta and (arg_index is None or delta.caller_changed or any(a.index == arg_index for a in delta.arguments)):
            return "needs_review"
        return note.decision

    def set_preset(self, preset: SignaturePreset) -> None:
        self._writable()
        if type(preset) is not SignaturePreset:
            raise TypeError("expected a signature preset")
        check_architecture(self.architecture, preset.abi)
        self._prior_presets.append((preset.func_ea, self._presets.get(preset.func_ea)))
        self._presets[preset.func_ea] = preset

    def undo_preset(self) -> bool:
        self._writable()
        if not self._prior_presets:
            return False
        ea, previous = self._prior_presets.pop()
        if previous is None:
            del self._presets[ea]
        else:
            self._presets[ea] = previous
        return True

    @property
    def memory_presets(self) -> Mapping[int, MemorySummary]:
        return MappingProxyType(self._summaries.copy())

    def set_memory_preset(self, func_ea: int, summary: MemorySummary | None) -> None:
        """Only an explicit query option applies these declarations to memory replay."""
        self._writable()
        _address(func_ea)
        if summary is None:
            self._summaries.pop(func_ea, None)
        else:
            encode_summary(summary, self.architecture)
            self._summaries[func_ea] = summary

    def targets(self, targets, **defaults) -> tuple[BatchTarget, ...]:
        """Explicit per-target presets take precedence over shared values."""
        return tuple(self._presets[t].as_target() if t in self._presets else BatchTarget(_address(t), **defaults)
                     for t in targets)

    def preview_transfer(self, previous: ReviewSession, mapping: dict[SiteKey, SiteKey]) -> tuple[NoteTransfer, ...]:
        """Show both decisions before a transfer, including missing argument positions."""
        if self.architecture != previous.architecture and "unknown" not in (self.architecture, previous.architecture):
            raise ValueError("incompatible architectures")
        if len(set(mapping.values())) != len(mapping):
            raise ValueError("ambiguous mapping")
        pending = []
        for source, dest in mapping.items():
            previous.current.check((*source, None))
            self.current.check((*dest, None))
        for note in previous.notes:
            source = note.key[:2]
            if source not in mapping or source not in previous.current.sites:
                continue
            if note.key[2] is not None and previous.current.sites[source].argument(note.key[2]) is None:
                # An older frame can mention arguments absent from the frame
                # whose build context the reviewer actually matched.
                continue
            dest = mapping[source]
            new = (*dest, note.key[2])
            existing = self._notes.get(new)
            status = "conflict" if existing else "ready"
            if new[2] is not None and self.current.sites[dest].argument(new[2]) is None:
                status = "uncovered"
            pending.append(NoteTransfer(note, new, status, existing))
        return tuple(pending)

    def transfer_notes(self, previous: ReviewSession, mapping: dict[SiteKey, SiteKey]) -> int:
        """Copy notes only for accepted one-to-one matches. Never override an existing decision."""
        self._writable()
        rows = self.preview_transfer(previous, mapping)
        if any(row.status == "conflict" for row in rows):
            raise ValueError("existing review would be overwritten")
        if any(row.status == "uncovered" for row in rows):
            raise ValueError("destination does not cover every reviewed position")
        for row in rows:
            note = row.source
            build = previous._frames[note.snapshot].build
            origin = (previous.database_id, build.build_id if build else None, note.key, note.snapshot)
            copied = replace(note, key=row.destination, snapshot=self.cursor, transferred=True)
            self._apply_note(NoteRevision("transfer", copied, origin))
        return len(rows)

    def to_dict(self) -> dict:
        if not self._frames:
            raise ValueError("no report to save")
        data = dict(type="ReviewSession", schema_version=SESSION_VERSION, database_id=self.database_id,
                    architecture=self.architecture, cursor=self.cursor, history=[f.to_dict() for f in self._frames],
                    notes=[n.to_dict() for n in self.notes], presets=[p.to_dict() for p in self.presets])
        if len(self._note_history) != len(self._notes) or any(n.source for n in self._note_history):
            data["note_history"] = [event.to_dict() for event in self._note_history]
        if len(self._prior_presets) > len(self._presets):
            data["preset_history"] = [[hex(ea), prior.to_dict() if prior else None]
                                      for ea, prior in self._prior_presets]
        if self._summaries:
            data["memory_presets"] = [[hex(ea), encode_summary(summary, self.architecture)]
                                      for ea, summary in self._summaries.items()]
        return data

    def save(self, path: str | Path) -> None:
        self._writable()
        text = json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise ValueError("split history before saving files over 128 MiB")
        with _atomic_output(path) as out:
            out.write(text)

    @classmethod
    def open(cls, path: str | Path, *, database_id: str | None = None,
             revision_id: str | None = None) -> Self:
        return cls.from_dict(load_document(path), database_id=database_id, revision_id=revision_id)

    @classmethod
    def from_dict(cls, data: dict, *, database_id: str | None = None,
                  revision_id: str | None = None) -> Self:
        """Validate in memory with the same revision checks as a file-based session."""
        _dict(data)
        if data.get("type") != "ReviewSession" or type(data.get("schema_version")) is not int or (
            data["schema_version"] != SESSION_VERSION
        ):
            raise ValueError("unsupported session schema")
        try:
            session = cls(data["database_id"], architecture=data["architecture"])
            for i, entry in enumerate(_list(data["history"])):
                parent = _optional(_number, _dict(entry)["parent"])
                if parent is not None and parent >= i:
                    raise ValueError("history parent must precede child")
                request = entry["request"]
                if request is not None:
                    mode, ea, fields = _list(request, 3)
                    request = (_text(mode), _ea(ea), _options(fields))
                keys = entry["visible"]
                visible = None if keys is None else tuple(tuple(_ea(x) for x in _list(k, 2)) for k in _list(keys))
                features = []
                for row in _list(entry.get("fingerprints", [])):
                    target, call, fp = _list(row, 3)
                    features.append(((_ea(target), _ea(call)), SiteFingerprint.from_dict(fp)))
                snapshot = ReviewSnapshot(read_report(entry["report"]), request, _options(entry["filters"]),
                                          visible, _optional(_read_key, entry["position"]), parent,
                                          _optional(_build, entry.get("build")), tuple(features),
                                          _revision(entry.get("revision_id")))
                session._frames.append(snapshot)
            session.visit(data["cursor"])
            # Validate declarations on the selected frame before applying caller-supplied access limits.
            session._live_revision = session.current.revision_id
            for n in _list(data["notes"]):
                note = _read_note(n)
                if note.key in session._notes:
                    raise ValueError("duplicate review note")
                session._apply_note(NoteRevision("transfer" if note.transferred else "annotate", note))
            if "note_history" in data:
                expected, session._notes = session._notes, {}
                session._note_history.clear()
                session._undo.clear()
                for event in _list(data["note_history"]):
                    origin = event["source"]
                    if origin is not None:
                        db, build, key, snapshot = _list(origin, 4)
                        origin = (_text(db), _optional(_text, build), _read_key(key), _number(snapshot))
                    session._apply_note(NoteRevision(_text(event["action"]), _read_note(event["note"]), origin))
                if session._notes != expected:
                    raise ValueError("note history does not reproduce active decisions")
            for p in _list(data["presets"]):
                preset = SignaturePreset(_ea(p["func_ea"]), p["abi"], p["count"], p["types"], p.get("return_size"))
                if preset.func_ea in session._presets:
                    raise ValueError("duplicate preset")
                session.set_preset(preset)
            if "preset_history" in data:
                session._prior_presets.clear()
                seen = set()
                for row in _list(data["preset_history"]):
                    key, p = _list(row, 2)
                    ea = _ea(key)
                    if ea not in session._presets or ((ea in seen) != (p is not None)):
                        raise ValueError("invalid preset history")
                    prior = None
                    if p is not None:
                        prior = SignaturePreset(_ea(p["func_ea"]), p["abi"], p["count"], p["types"], p.get("return_size"))
                        if prior.func_ea != ea:
                            raise ValueError("preset history target mismatch")
                        check_architecture(session.architecture, prior.abi)
                    seen.add(ea)
                    session._prior_presets.append((ea, prior))
                if seen != session._presets.keys():
                    raise ValueError("incomplete preset history")
            for row in _list(data.get("memory_presets", [])):
                key, declaration = _list(row, 2)
                ea = _ea(key)
                if ea in session._summaries:
                    raise ValueError("duplicate memory preset")
                session.set_memory_preset(ea, decode_summary(declaration, session.architecture))
            session._readonly = database_id != session.database_id
            session._live_revision = _revision(revision_id)
            return session
        except (KeyError, IndexError, TypeError, RecursionError, AttributeError) as error:
            raise ValueError("invalid review session") from error


def migrate_report(data: dict, *, database_id: str = "offline-import",
                   architecture: str = "unknown") -> ReviewSession:
    """Import v1 call data as a v2 history without assuming a live database or synthesizing evidence."""
    session = ReviewSession(database_id, architecture=architecture)
    session.record(read_report(data))
    return session

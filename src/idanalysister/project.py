"""Portable, data-only case files. Evidence belongs to a snapshot, never a global path number."""
from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path
from typing import Self

from idanalysister.api.reading import _dict, _ea, _list, _number, _optional, _text, load_document
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import BatchReport
from idanalysister.api.workbench import (
    ReviewNote, ReviewSession, _address, _key_data, _read_key, migrate_report,
)
from idanalysister.core.architecture import architecture_name
from idanalysister.documents import _copy, _encode, read_evidence
from idanalysister.locators.base import is_builtin_locator
from idanalysister.version import __version__

PROJECT_VERSION = 1


def _digest(payload):
    return hashlib.sha256(_encode(payload).encode("utf-8")).hexdigest()


def _label(text):
    if not _text(text).strip() or len(text) > 128:
        raise ValueError("expected a short, nonempty local label")
    return text


def _scope(frame, func_ea):
    reports = frame.report.reports if isinstance(frame.report, BatchReport) else (frame.report,)
    return next((r.scope.to_dict() for r in reports if r.func_ea == func_ea and r.scope), None)


def _check_architecture(info):
    architectures = {_text(info["architecture"]), _text(info.get("extractor_architecture", "unknown"))}
    for item in (info["scope"] or {}).get("settings", ()):
        if item.startswith("architecture="):
            architectures.add(item.partition("=")[2])
    if len(architectures - {"unknown"}) > 1:
        raise ValueError("incompatible evidence architecture")


def _context(session, extractor, settings, target):
    frame = session.current
    info = dict(package=__version__, architecture=session.architecture, revision=frame.revision_id,
                build=frame.build.to_dict() if frame.build else None, scope=_scope(frame, target),
                settings=_copy(_dict(settings)) if settings is not None else {},
                policy=None, engine=None, budgets=None, extensions=None, signatures=[])
    if extractor is not None:
        extractor._sync_database()
        info["extractor_architecture"] = architecture_name(extractor.port)
        info["locators"] = [item.name if is_builtin_locator(item) else "opaque"
                            for item in extractor.registry.all()]
        info.update(policy=extractor.analysis_mode.value, engine=extractor.engine_mode,
                    budgets={k: getattr(extractor, k) for k in
                             ("max_steps", "max_blocks", "max_arguments", "max_candidates", "max_evidence")})
        if extractor.extensions is not None:
            info["extensions"] = extractor.extensions.manifest()
        if extractor.return_policy is not None:
            policy = extractor.return_policy
            info["budgets"]["returns"] = {k: getattr(policy, k) for k in
                                          ("max_steps", "max_functions", "max_paths", "max_depth")}
            for ea, spec in policy.signatures.items():
                info["signatures"].append(dict(target=hex(ea), count=spec.num_args, return_size=spec.return_size,
                                               convention=getattr(spec.convention, "name", None)))
    _check_architecture(info)
    return info


def _position(frame, doc, func, call, arg):
    """Derive bindings only where the serialized query identifies a unique site."""
    supplied = _optional(_address, func), _optional(_address, call), _optional(_number, arg)
    kind = doc["type"]
    recorded = doc.get("call_ea")
    if kind in ("MemoryReport", "MemoryChanges", "JointCall"):
        if kind == "MemoryReport":
            recorded = doc["target_ea"]
        if kind == "MemoryChanges":
            recorded = doc["after_ea"]
        request = doc.get("request") if kind == "JointCall" else doc
        selected = _dict(request).get("arg_index") if request is not None else None
        if selected is not None:
            if arg is not None and arg != selected:
                raise ValueError("memory argument does not match attachment")
            arg = _number(selected)
    if recorded is not None:
        if call is not None and call != _ea(recorded):
            raise ValueError("call address does not match evidence")
        call = _ea(recorded)
    if kind == "CallPaths":
        if func is not None and func != _ea(doc["func_ea"]):
            raise ValueError("path target does not match evidence")
        func = _ea(doc["func_ea"])
    if kind == "DiscoveryReport" and call is None:
        if func is not None or arg is not None or not any(
            s.caller_ea == _ea(doc["caller_ea"]) for s in frame.sites.values()
        ):
            raise ValueError("caller outside current snapshot")
        return supplied
    if call is None:
        raise ValueError("select a call for this evidence")
    if func is None:
        matches = [k[0] for k in frame.sites if k[1] == call]
        if len(matches) != 1:
            raise ValueError("select an unambiguous target")
        func, = matches
    frame.check((func, call, arg))
    site = frame.sites[func, call]
    if kind in ("DiscoveryReport", "DiscoveredCall"):
        found = doc if kind == "DiscoveredCall" else next(
            (s for s in doc["call_sites"] if _ea(s["call_ea"]) == call), None)
        if not found or (found["caller_ea"] is not None and site.caller_ea != _ea(found["caller_ea"])):
            raise ValueError("wrong caller or missing discovery site")
        if found["targets"] and not any(_ea(t["func_ea"]) == func for t in found["targets"]):
            raise ValueError("different discovery target")
    if kind == "JointCall":
        targets = {p["target"] for p in doc["paths"] if p["target"] is not None}
        if targets and hex(func) not in targets:
            raise ValueError("unrelated joint target")
    return func, call, arg


def _binding(frame):
    return {"build": frame.build.to_dict() if frame.build else None, "revision": frame.revision_id,
            "report": _digest(frame.report.to_dict())}


def _opinion(data):
    key = _read_key(data["key"])
    return ReviewNote(key, _text(data["decision"]), _text(data["comment"]), tuple(_list(data["tags"], 128)), 0)


def _packet_id(snapshot, packet):
    # Exports of the same set in two different filter orders represent one vote.
    ordered = sorted(packet["items"], key=lambda item: _encode(item["key"]))
    return _digest(dict(snapshot=snapshot, packet=dict(packet, items=ordered)))


def _check_opinions(session, snapshot, packet, *, stored=False):
    frame = session.history[snapshot]
    _dict(packet, "ReviewOpinions")
    expected = _binding(frame)
    # The first set_build may add metadata to an existing frame. Previously
    # received opinions retain their original (unidentified) build, but a new
    # import with that same missing build cannot be accepted on a named build.
    if stored and _dict(packet["binding"])["build"] is None:
        expected["build"] = None
    if (_number(packet["schema_version"]) != 1 or packet["database_id"] != session.database_id
            or packet["architecture"] != session.architecture or packet["binding"] != expected
            or set(packet) != {"type", "schema_version", "database_id", "architecture", "reviewer", "binding", "items"}):
        raise ValueError("different database, revision, build or evidence, compare snapshots first")
    _label(packet["reviewer"])
    keys = set()
    for row in _list(packet["items"]):
        note = _opinion(_dict(row))
        frame.check(note.key)
        if note.key in keys or set(row) != {"key", "decision", "comment", "tags"}:
            raise ValueError("duplicate or malformed opinion")
        keys.add(note.key)
    if not keys:
        raise ValueError("no opinions to receive")


class ReviewProject:
    """A local collection of review snapshots, typed evidence and independent opinions."""

    def __init__(self, session: ReviewSession):
        if not isinstance(session, ReviewSession):
            raise TypeError("expected ReviewSession")
        self.session = session
        self.extras: dict = {}
        self._attachments: dict[str, dict] = {}
        self._inbox: dict[str, dict] = {}
        self._references: dict[str, dict] = {}

    def attach(self, document, *, func_ea=None, call_ea=None, arg_index=None, settings=None, extractor=None) -> str:
        """Associate one query with this frame. Repeated captures of identical evidence share an id."""
        self.session._writable()
        doc = read_evidence(document if type(document) is dict else document.to_dict())
        target, call, arg = _position(self.session.current, doc, func_ea, call_ea, arg_index)
        entry = dict(snapshot=self.session.cursor, func_ea=_optional(hex, target), call_ea=_optional(hex, call),
                     arg_index=arg, document=doc, context=_context(self.session, extractor, settings, target))
        identity = _digest(entry)
        self._attachments[identity] = entry
        return identity

    def attachments(self, snapshot: int | None = None) -> tuple[dict, ...]:
        """Return detached records with integer addresses. None selects all snapshots."""
        if snapshot is not None and _number(snapshot) >= len(self.session.history):
            raise ValueError("unknown snapshot")
        return tuple(dict(_copy(row), id=key, func_ea=_optional(_ea, row["func_ea"]),
                          call_ea=_optional(_ea, row["call_ea"]))
                     for key, row in self._attachments.items() if snapshot is None or row["snapshot"] == snapshot)

    def archive(self, name: str, other: ReviewProject) -> None:
        """Retain a read-only reference to another build without recursively nesting archives."""
        self.session._writable()
        if _label(name) in self._references or self is other:
            raise ValueError("choose a distinct build and label")
        self._references[name] = other._payload(include_references=False)

    @property
    def references(self) -> tuple[str, ...]:
        return tuple(self._references)

    def reference(self, name: str) -> ReviewProject:
        """Open a detached, read-only comparison project."""
        return type(self)._restore(_copy(self._references[name]), None, None, nested=True)

    def opinions(self, reviewer: str, positions=None) -> dict:
        """Only send selected decisions on the active snapshot. This is a private document."""
        session = self.session
        keys = [n.key for n in session.notes if n.snapshot == session.cursor] if positions is None else list(positions)
        items = []
        for key in keys:
            session.current.check(key)
            note = session.note(*key)
            if note is None or note.snapshot != session.cursor:
                raise ValueError("opinion is missing or belongs to a different snapshot")
            items.append(dict(key=_key_data(key), decision=session.status(*key),
                              comment=note.comment, tags=list(note.tags)))
        packet = dict(type="ReviewOpinions", schema_version=1, reviewer=_label(reviewer),
                      database_id=session.database_id, architecture=session.architecture,
                      binding=_binding(session.current), items=items)
        _check_opinions(session, session.cursor, packet)
        return packet

    def _preview(self, packet, *, stored=False):
        try:
            data = _dict(packet)
            _check_opinions(self.session, self.session.cursor, data, stored=stored)
            item_id = _packet_id(self.session.cursor, data)
            rows = []
            for record in data["items"]:
                note = _opinion(record)
                local = self.session.note(*note.key)
                status = self.session.status(*note.key)
                conflict = local is not None and status != note.decision
                rows.append(dict(key=_key_data(note.key), local=local.to_dict() if local else None,
                                 status=status, incoming=_copy(record), conflict=conflict))
            return dict(id=item_id, duplicate=item_id in self._inbox, reviewer=data["reviewer"], rows=rows,
                        unbound=data["binding"]["build"] is None and self.session.current.build is not None)
        except (KeyError, TypeError, IndexError, AttributeError) as exc:
            raise ValueError("invalid review opinions") from exc

    def preview_merge(self, packet: dict) -> dict:
        """Display every difference before recording a packet. Never choose a winner implicitly."""
        return self._preview(packet)

    def merge(self, packet: dict) -> str:
        """Record parallel opinions once. Local conclusions and engine evidence remain untouched."""
        self.session._writable()
        identity = self.preview_merge(packet)["id"]
        if identity not in self._inbox:
            self._inbox[identity] = dict(snapshot=self.session.cursor, packet=_copy(packet))
        return identity

    def undo_merge(self, identity: str) -> None:
        self.session._writable()
        if identity not in self._inbox or self._inbox[identity]["snapshot"] != self.session.cursor:
            raise ValueError("no matching import on this snapshot")
        del self._inbox[identity]

    def reviews(self) -> tuple[dict, ...]:
        """Return a side-by-side comparison against the current local decisions."""
        return tuple(self._preview(row["packet"], stored=True) for row in self._inbox.values()
                     if row["snapshot"] == self.session.cursor)

    def overview(self) -> dict:
        """Summarize the full active snapshot, irrespective of the UI filter."""
        session = self.session
        frame = session.current
        state = Counter(session.status(*note.key) for note in session.notes)
        delta = session.compare() if frame.parent is not None else None
        builds = {(f.build.module, f.build.build_id) for f in session.history if f.build}
        for reference in self._references.values():
            for entry in reference["session"]["history"]:
                build = entry["build"]
                if build:
                    builds.add((build["module"], build["build_id"]))
        positions = {}
        for review in self.reviews():
            for row in review["rows"]:
                votes = positions.setdefault(tuple(row["key"]), set())
                if row["local"] is not None:
                    votes.add(row["status"])
                votes.add(row["incoming"]["decision"])
        return dict(snapshots=len(session.history), builds=len(builds), references=len(self._references),
                    attachments=len(self._attachments), calls=len(frame.sites),
                    arguments=sum(len(s.arguments) for s in frame.sites.values()), notes=len(session.notes),
                    pending=len(session.queue(status="pending", report=frame.report)), needs_review=state["needs_review"],
                    uncovered=state["uncovered"], gaps=len(delta.uncovered) if delta else 0,
                    changed=len(delta.changed) if delta else 0, conflicts=sum(len(v) > 1 for v in positions.values()))

    def redacted(self) -> dict:
        """A non-importable count-only summary. Never include free text or extension fields."""
        return dict(type="ProjectCounts", schema_version=1, counts=self.overview(),
                    evidence=dict(Counter(entry["document"]["type"] for entry in self._attachments.values())))

    def export_html(self, path: str | Path, *, language: str = "en") -> None:
        """Write a private, script-free, offline review with per-site evidence."""
        from idanalysister.project_html import render

        with _atomic_output(path) as out:
            out.writelines(render(self, language))

    def _payload(self, *, include_references=True):
        return dict(type="ReviewProject", schema_version=PROJECT_VERSION, session=self.session.to_dict(),
                    evidence=_copy(self._attachments), opinions=_copy(self._inbox), extras=_copy(_dict(self.extras)),
                    references=_copy(self._references) if include_references else {})

    def to_dict(self) -> dict:
        """Checksum covers the index and its records, including any missing or orphaned attachments."""
        data = self._payload()
        data["checksum"] = _digest(data)
        return data

    def save(self, path: str | Path) -> None:
        self.session._writable()
        document = self.to_dict()
        # Do not overwrite the only good archive with inconsistent or unopenable data.
        type(self).from_dict(document)
        with _atomic_output(path) as out:
            out.write(_encode(document, ordered=True) + "\n")

    @classmethod
    def _restore(cls, payload, database_id, revision_id, *, nested=False):
        if (set(_dict(payload, "ReviewProject")) !=
                {"type", "schema_version", "session", "evidence", "opinions", "extras", "references"}
                or _number(payload["schema_version"]) != PROJECT_VERSION):
            raise ValueError("unsupported project schema")
        session = ReviewSession.from_dict(_dict(payload["session"]), database_id=database_id, revision_id=revision_id)
        if _encode(session.to_dict()) != _encode(payload["session"]):
            raise ValueError("unsupported or lossy session fields")
        result = cls(session)
        result.extras = _dict(payload["extras"])
        history = session.history
        for key, entry in _dict(payload["evidence"]).items():
            if _digest(entry) != key:
                raise ValueError("corrupt evidence attachment")
            frame = history[_number(entry["snapshot"])]
            context = _dict(entry["context"])
            func = _optional(_ea, entry["func_ea"])
            call = _optional(_ea, entry["call_ea"])
            arg = _optional(_number, entry["arg_index"])
            doc = read_evidence(entry["document"])
            if ((func, call, arg) != _position(frame, doc, func, call, arg)
                    or context["revision"] != frame.revision_id or context["architecture"] != session.architecture
                    or context["scope"] != _scope(frame, func)
                    or context["build"] is not None and (not frame.build or frame.build.to_dict() != context["build"])):
                raise ValueError("wrong attachment binding")
            _dict(context["settings"])
            _text(context["package"])
            _check_architecture(context)
            result._attachments[key] = entry
        for key, entry in _dict(payload["opinions"]).items():
            _check_opinions(session, _number(entry["snapshot"]), entry["packet"], stored=True)
            if (set(entry) != {"snapshot", "packet"}
                    or key != _packet_id(entry["snapshot"], entry["packet"])):
                raise ValueError("corrupt opinion import")
            result._inbox[key] = entry
        for name, ref in _dict(payload["references"]).items():
            if nested:
                raise ValueError("nested build archives are not allowed")
            cls._restore(ref, None, None, nested=True)
            result._references[_label(name)] = ref
        return result

    @classmethod
    def from_dict(cls, data: dict, *, database_id: str | None = None, revision_id: str | None = None) -> Self:
        """Default to a read-only view until database identity and revision have been matched."""
        try:
            payload = _copy(_dict(data, "ReviewProject"))
            if payload.pop("checksum", None) != _digest(payload):
                raise ValueError("project checksum mismatch")
            return cls._restore(payload, database_id, revision_id)
        except (KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError) as exc:
            raise ValueError("invalid review project") from exc

    @classmethod
    def open(cls, path: str | Path, *, database_id: str | None = None, revision_id: str | None = None) -> Self:
        return cls.from_dict(load_document(path), database_id=database_id, revision_id=revision_id)


def migrate_project(data: dict, *, database_id: str = "offline-import", architecture: str = "unknown") -> ReviewProject:
    """Preflight migration in memory. Retain original identities and never execute a saved request."""
    if _dict(data).get("type") == "ReviewProject":
        return ReviewProject.from_dict(data)
    if data.get("type") == "ReviewSession":
        book = ReviewSession.from_dict(data)
        if _encode(book.to_dict()) != _encode(data):
            raise ValueError("session has unsupported or lossy fields")
    else:
        book = migrate_report(data, database_id=database_id, architecture=architecture)
    return ReviewProject(book)

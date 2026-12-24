"""Local task execution and offline evidence review. Commands never import code from input data."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from idanalysister.api.automation import CheckpointPolicy, resume_job, run_incremental
from idanalysister.api.checkpoints import load_checkpoint
from idanalysister.api.journal import Journal, Timings
from idanalysister.api.reading import MAX_FILE_BYTES, load_document, read_report
from idanalysister.api.sharing import redacted_preview
from idanalysister.api.targets import preview_targets
from idanalysister.compatibility import check_compatibility
from idanalysister.config.portable import check_architecture, migrate_config
from idanalysister.core.architecture import architecture_name
from idanalysister.documents import read_evidence
from idanalysister.errors import IdanalysisterError, WrongThreadError
from idanalysister.project import ReviewProject, migrate_project
from idanalysister.tasks import ExecutionUnavailable, Task, native_executor
from idanalysister.version import __version__


def _parser():
    parser = argparse.ArgumentParser(prog="idanalysister", description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("diagnose", "inspect this interpreter and any already-open IDA session"),
        ("validate", "check a report, session, project, task, checkpoint or config offline"),
        ("preview", "resolve the targets of a task using an explicit local IDA input"),
        ("run", "execute a declared batch on a private copy with idalib"),
        ("filter", "write a filtered call report"),
        ("diff", "compare call evidence, configuration and coverage"),
        ("redact", "write a shareable preview containing categories and counts"),
        ("queue", "list pending review positions or search decisions by status and tag"),
        ("causes", "group unresolved evidence by cause"),
        ("project", "import a report or session into a new project"),
        ("overview", "count active review work in a local project or session"),
        ("html", "write an offline private review with expandable evidence"),
        ("migrate", "convert a report or configuration into a new document"),
    ):
        sub = commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        if name == "diagnose":
            sub.add_argument("--probe-hexrays", action="store_true")
            continue
        if name == "migrate":
            sub.add_argument("arguments", nargs=argparse.REMAINDER)
            continue
        sub.add_argument("source", type=Path)
        if name == "diff":
            sub.add_argument("after", type=Path)
        if name == "project":
            sub.add_argument("--database-id", default="offline-import")
        if name == "html":
            sub.add_argument("--language", choices=("en", "zh-CN"), default="en")
            sub.add_argument("-o", "--output", required=True, type=Path, help="new private HTML file")
            continue
        if name in ("run", "preview"):
            sub.add_argument("--database", type=Path, required=True, help="local, trusted IDA input")
        if name == "run":
            sub.add_argument("--checkpoint", type=Path, help="private resumable index path")
            sub.add_argument("--every", type=int, help="save interval in completed calls (default 256)")
            sub.add_argument("--chunk-size", type=int, help="calls per checkpoint part (default 128)")
            sub.add_argument("--strategy", choices=("reuse", "auto", "recompute"))
        if name == "filter":
            for flag in ("func-ea", "caller-ea", "start-ea", "end-ea", "stop-ea"):
                sub.add_argument("--" + flag, type=lambda value: int(value, 16))
            sub.add_argument("--arg-index", type=int)
            for flag in ("type-name", "kind", "status", "reason", "coverage", "assumption",
                         "limit", "comparison", "evidence-level", "text"):
                sub.add_argument("--" + flag)
            sub.add_argument("--raw", action="store_true")
            sub.add_argument("--truncated", action=argparse.BooleanOptionalAction)
        if name == "queue":
            sub.add_argument("--status")
            sub.add_argument("--tag")
        if name not in ("overview", "validate", "preview"):
            sub.add_argument("-o", "--output", required=True, type=Path, help="new UTF-8 JSON file")
    return parser


def _write(path: Path, data: dict):
    raw = (json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("output exceeds the local JSON limit")
    with path.open("xb") as stream:
        stream.write(raw)


def _emit(data):
    print(json.dumps(data, ensure_ascii=True, allow_nan=False))


def _validate(path, data):
    kind = data.get("type")
    if kind == "AnalysisTask":
        return Task(data).summary()
    if kind == "AnalysisConfig":
        migrate_config(data)
    elif kind == "IncrementalCheckpoint":
        load_checkpoint(data)
    elif kind == "ChunkedCheckpoint":
        Journal(path, Timings()).validate()
    elif kind in ("ReviewProject", "ReviewSession"):
        migrate_project(data)
    elif kind in ("BatchReport", "ExtractionReport", "CallSiteResult"):
        read_report(data)
    else:
        read_evidence(data)
    return {}


def _execute(args, task):
    policy = None
    if args.command == "run":
        overrides = {k: v for k, v in vars(args).items() if k in ("every", "chunk_size", "strategy") and v is not None}
        if args.checkpoint is not None:
            if args.checkpoint.resolve() in (args.source.resolve(), args.output.resolve(), args.database.resolve()):
                raise ValueError("use a dedicated checkpoint")
            policy = CheckpointPolicy(args.checkpoint, **overrides)
        elif overrides:
            raise ValueError("checkpoint options require --checkpoint")
    with native_executor(task, args.database) as (ex, identity):
        settings = task.summary()
        settings["input_id"] = identity
        settings["processor"] = architecture_name(ex.port)
        if task.returns:
            for signature in task.returns.signatures.values():
                check_architecture(settings["processor"], getattr(signature.convention, "name", None))
        abi, count, specs = ex.build_from_config(task.config)
        targets = preview_targets(ex, task.targets)
        if args.command == "preview":
            _emit(dict(settings=settings, **targets.to_dict()))
            return 0 if targets.valid else 2
        if not targets.valid:
            _emit(dict(settings=settings, error="invalid_targets", choices=[c.status for c in targets.choices]))
            return 2
        job = resume_job(ex, targets.require(), abi, count, specs, policy=policy, database_id=identity,
                         profile_id=task.profile, trace=task.trace)
        report, stats = run_incremental(job)
        _write(args.output, report.to_dict())
        positions = {ea: n for n, ea in enumerate(targets.addresses)}
        failures = [dict(target_index=positions[row.func_ea], message=row.message) for row in report.failures]
        _emit(dict(settings=settings, complete=report.complete, cancelled=report.cancelled, calls=report.call_count,
                   failures=failures, progress=stats.to_dict()))
        return 0 if report.complete else 4


def _dispatch(args):
    command = args.command
    if command == "diagnose":
        result = check_compatibility(probe_hexrays=args.probe_hexrays)
        _emit(dict(version=__version__, compatible=result.compatible, **asdict(result)))
        return 0
    if command == "migrate":
        from idanalysister.migrate import main as migrate
        return migrate(args.arguments)
    suffix = ".html" if command == "html" else ".json"
    if hasattr(args, "output") and (args.output.suffix.lower() != suffix or os.path.lexists(args.output)):
        raise FileExistsError("choose a new destination")
    data = load_document(args.source)
    if command == "validate":
        summary = _validate(args.source, data)
        _emit(dict(valid=True, type=data["type"], schema_version=data["schema_version"], **summary))
        return 0
    if command in ("run", "preview"):
        return _execute(args, Task(data))
    project = migrate_project(data, database_id=getattr(args, "database_id", "offline-import"))
    session = project.session
    report = session.current.report
    if command == "overview":
        _emit(project.overview())
        return 0
    if command == "html":
        from idanalysister.project_html import render

        with args.output.open("x", encoding="utf-8", newline="") as stream:
            stream.writelines(render(project, args.language))
        _emit(dict(command=command, written=True))
        return 0
    if command == "project":
        output = project.to_dict()
        ReviewProject.from_dict(output)
    elif command == "queue":
        keys = session.queue(status=args.status, tag=args.tag, report=report)
        output = dict(positions=[[hex(t), hex(c), i] for t, c, i in keys])
    elif command == "causes":
        output = dict(causes=[c.to_dict() for c in session.causes(report=report)])
    elif command == "filter":
        options = {k: v for k, v in vars(args).items() if k not in ("command", "source", "output") and v is not None}
        output = report.filter(**options).to_dict()
    elif command == "diff":
        after = migrate_project(load_document(args.after)).session.current.report
        output = report.diff_evidence(after).to_dict()
    elif command == "redact":
        output = (project.redacted() if data.get("type") == "ReviewProject"
                  else redacted_preview(report, session=session).to_dict())
    else:
        raise ValueError("unknown command")
    _write(args.output, output)
    _emit(dict(command=command, written=True))
    return 0


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        print("Interrupted. The last published checkpoint is still readable.", file=sys.stderr)
        return 130
    except (ExecutionUnavailable, WrongThreadError, ImportError):
        print("IDA executor unavailable. Check idalib, input compatibility and main thread.", file=sys.stderr)
        return 3
    except FileExistsError:
        suffix = ".html" if args.command == "html" else ".json"
        print(f"Choose a new {suffix} destination. Existing output files are never overwritten.", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, IdanalysisterError, RuntimeError,
            OverflowError, RecursionError) as exc:
        # Validation exceptions can include database names, addresses, comments and payloads.
        print(f"{args.command} failed ({type(exc).__name__}). Check the input, settings and output.", file=sys.stderr)
    return 2

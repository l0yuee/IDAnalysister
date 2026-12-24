"""Data-only task settings and an explicitly selected headless IDA execution context."""

from __future__ import annotations

import hashlib
import json
import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from idanalysister.api.assessment import AnalysisMode
from idanalysister.api.facade import ParamExtractor
from idanalysister.api.reading import _dict, _ea, _flag, _list, _number, _text
from idanalysister.api.returns import ReturnPolicy
from idanalysister.compatibility import check_compatibility
from idanalysister.config.portable import check_architecture, migrate_config
from idanalysister.config.schema import build_from_config
from idanalysister.extensions import ExtensionRegistry
from idanalysister.interproc.models import FunctionSpec
from idanalysister.version import __version__


class ExecutionUnavailable(RuntimeError):
    """The chosen native executor is unavailable or could not open the input."""


_LIMITS = {
    "max_steps": 200, "max_blocks": 64, "cache_size": 4096, "max_evidence": 128,
    "max_candidates": 8, "max_arguments": 65536,
}


def _returns(data: dict, architecture: str) -> ReturnPolicy:
    if _dict(data).keys() - {"signatures", "max_depth", "max_functions", "max_steps", "max_paths"}:
        raise ValueError("invalid return policy")
    signatures = {}
    for address, spec in _dict(data.get("signatures", {})).items():
        if _dict(spec).keys() - {"convention", "num_args", "return_size"}:
            raise ValueError("invalid signature")
        check_architecture(architecture, spec.get("convention"))
        abi, count, _ = build_from_config(spec, extensions=ExtensionRegistry())
        signatures[_ea(address)] = FunctionSpec(abi, count, spec.get("return_size"))
    return ReturnPolicy(signatures, **{k: v for k, v in data.items() if k != "signatures"})


class Task:
    """Fail before opening a database if a task specifies an unknown option."""

    def __init__(self, data: dict):
        if _number(_dict(data, "AnalysisTask").get("schema_version")) != 1 or data.keys() - {
                "type", "schema_version", "targets", "query", "architecture", "engine_mode", "analysis_mode",
                "trace", "budgets", "returns"}:
            raise ValueError("unsupported task format")
        self.targets = _list(data["targets"], 65536)
        if not self.targets:
            raise ValueError("missing targets")
        for token in self.targets:
            if type(token) is int and 0 <= token < 2**64 - 1:
                continue
            if not _text(token).strip() or len(token) > 4096 or "\0" in token:
                raise ValueError("invalid target")
        self.config = migrate_config(_dict(data["query"]), architecture=data.get("architecture", "auto"))
        self.trace = _flag(data.get("trace", True))
        self.engine = _text(data.get("engine_mode", "raw"))
        if self.engine not in ("raw", "compare", "fallback"):
            raise ValueError("invalid engine mode")
        self.mode = AnalysisMode(_text(data.get("analysis_mode", "balanced"))).value
        limits = _dict(data.get("budgets", {}))
        if limits.keys() - _LIMITS.keys():
            raise ValueError("unknown budget")
        self.budgets = _LIMITS | limits
        for name, value in self.budgets.items():
            if _number(value) > (65536 if name == "max_arguments" else 1_000_000):
                raise ValueError("task exceeds the batch execution limits")
            if value == 0 and name not in ("max_steps", "max_blocks", "cache_size"):
                raise ValueError("budget must be positive")
        self.returns = _returns(data["returns"], self.config["architecture"]) if "returns" in data else None
        text = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        self.profile = hashlib.sha256(text.encode("utf-8")).hexdigest()

    def summary(self) -> dict:
        """Omit the database path, names and the bodies of type and signature declarations."""
        return dict(version=__version__, task_id=self.profile, targets=len(self.targets), trace=self.trace,
                    analysis_mode=self.mode, engine_mode=self.engine, budgets=self.budgets,
                    architecture=self.config["architecture"], returns=self.returns is not None)

    def extractor(self, port=None) -> ParamExtractor:
        return ParamExtractor(port, engine_mode=self.engine, analysis_mode=self.mode, return_policy=self.returns,
                              extensions=ExtensionRegistry(), **self.budgets)


@contextmanager
def native_executor(task: Task, source: Path):
    """Open only a private copy. Derive the identity from the exact bytes of that copy."""
    if not source.is_file():
        raise ValueError("expected one local database or input file")
    try:
        import idapro
    except Exception as error:
        raise ExecutionUnavailable("idalib is unavailable") from error
    with TemporaryDirectory(prefix="ida-task-") as root:
        local = Path(root) / source.name
        shutil.copyfile(source, local)
        with local.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        try:
            status = idapro.open_database(str(local), True)
        except Exception as error:
            raise ExecutionUnavailable("unable to open input") from error
        if status:
            raise ExecutionUnavailable("unable to open input")
        try:
            import ida_auto

            if not ida_auto.auto_wait() or not check_compatibility().compatible:
                raise ExecutionUnavailable("incompatible or incomplete database")
            with task.extractor() as ex:
                yield ex, digest
        finally:
            idapro.close_database(False)

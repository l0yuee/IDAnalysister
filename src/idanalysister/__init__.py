"""idanalysister — argument extraction and bounded value tracing for IDA Pro.

The only symbols most users need are re-exported here; internal modules
(`core`, `locators`, `adapters`, ...) are implementation detail and may change
without notice.
"""

from idanalysister.api.analysis import ReportDiff, ReportStatistics, ValueGroup, site_status, value_kind
from idanalysister.api.batch import BatchJob, BatchProgress, BatchTarget
from idanalysister.api.comparison import ComparisonStatus, EngineComparison
from idanalysister.api.facade import ParamExtractor
from idanalysister.api.results import (
    ArgumentResult, ArgumentTrackingResult, BatchFailure, BatchReport, CallSiteResult, ExtractionReport,
)
from idanalysister.conventions.base import EntrySlot
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.templates import (
    CDECL,
    FASTCALL,
    MS_X64,
    STDCALL,
    SYSV_X64,
    THISCALL,
)
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.ida_types import ArgPart
from idanalysister.core.tracking import ArgumentAccess, TrackedLocation
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind, ValueLattice
from idanalysister.interproc.models import CallRelation, FunctionSpec, FunctionSummary, Transform, ValueRelation
from idanalysister.interproc.origins import OriginPath, OriginResult, OriginStep
from idanalysister.postproc.base import CallContext, ContextProcessor
from idanalysister.typespec import AggregateValue, DataType
from idanalysister.typespec.argtype import ArgTypeSpec

__all__ = [
    "ParamExtractor",
    "EngineComparison",
    "ComparisonStatus",
    "ArgPart",
    "ConventionBuilder",
    "ValueKind",
    "CallContext",
    "ContextProcessor",
    "AggregateValue",
    "DataType",
    "FunctionSpec",
    "FunctionSummary",
    "CallRelation",
    "ValueRelation",
    "Transform",
    "OriginPath",
    "OriginResult",
    "OriginStep",
    "BatchTarget",
    "BatchJob",
    "BatchProgress",
    "BatchReport",
    "BatchFailure",
    "ReportStatistics",
    "ReportDiff",
    "ValueGroup",
    "site_status",
    "value_kind",
    "CallSiteResult",
    "ArgumentResult",
    "ArgumentTrackingResult",
    "ArgumentAccess",
    "TrackedLocation",
    "EntrySlot",
    "ExtractionReport",
    "ArgumentTrace",
    "EvidenceStep",
    "Candidate",
    "ArgTypeSpec",
    "ValueLattice",
    "Unknown",
    "Concrete",
    "MemoryRef",
    "Symbolic",
    "UnknownReason",
    "CDECL",
    "STDCALL",
    "FASTCALL",
    "THISCALL",
    "MS_X64",
    "SYSV_X64",
]

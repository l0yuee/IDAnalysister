"""idanalysister — argument extraction and bounded value tracing for IDA Pro.

The package root and `idanalysister.extensions` publish the stable 1.x
interfaces in their respective __all__ lists. Implementation modules can
change independently.
"""

from idanalysister.api.analysis import ReportDiff, ReportStatistics, ValueGroup, site_status, value_kind
from idanalysister.api.assessment import AnalysisMode, EvidenceLevel
from idanalysister.api.batch import BatchJob, BatchProgress, BatchTarget
from idanalysister.api.comparison import ComparisonStatus, EngineComparison
from idanalysister.api.facade import ParamExtractor
from idanalysister.api.results import (
    ArgumentResult, ArgumentTrackingResult, BatchFailure, BatchReport, CallSiteResult, ExtractionReport,
)
from idanalysister.compatibility import CompatibilityReport, check_compatibility
from idanalysister.config.schema import build_from_config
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
from idanalysister.core.values import Concrete, MemoryRef, MutatedRegion, Symbolic, Unknown, ValueKind, ValueLattice
from idanalysister.errors import ConventionError, IdanalysisterError
from idanalysister.extensions import ExtensionPack, ExtensionRegistry, LocatorSpec
from idanalysister.interproc.models import CallRelation, FunctionSpec, FunctionSummary, Transform, ValueRelation
from idanalysister.interproc.origins import OriginPath, OriginResult, OriginStep
from idanalysister.postproc.base import CallContext, ContextProcessor
from idanalysister.typespec import AggregateValue, DataType
from idanalysister.typespec.argtype import ArgTypeSpec
from idanalysister.version import API_VERSION, REPORT_SCHEMA_VERSION, __version__

__all__ = [
    "__version__",
    "API_VERSION",
    "CompatibilityReport",
    "check_compatibility",
    "REPORT_SCHEMA_VERSION",
    "EvidenceLevel",
    "AnalysisMode",
    "IdanalysisterError",
    "ConventionError",
    "build_from_config",
    "ExtensionPack",
    "ExtensionRegistry",
    "LocatorSpec",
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
    "MutatedRegion",
    "Symbolic",
    "UnknownReason",
    "CDECL",
    "STDCALL",
    "FASTCALL",
    "THISCALL",
    "MS_X64",
    "SYSV_X64",
]

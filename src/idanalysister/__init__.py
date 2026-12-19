"""idanalysister — argument extraction and bounded value tracing for IDA Pro.

The package root and `idanalysister.extensions` publish the stable 2.x
interfaces in their respective __all__ lists. Implementation modules can
change independently.
"""

from idanalysister.api.analysis import ReportDiff, ReportStatistics, ValueGroup, site_status, value_kind
from idanalysister.api.assessment import AnalysisMode, EvidenceLevel
from idanalysister.api.batch import BatchJob, BatchProgress, BatchTarget
from idanalysister.api.builds import BuildComparison, BuildIdentity, BuildMatch, SiteFingerprint, compare_builds
from idanalysister.api.comparison import ComparisonStatus, EngineComparison
from idanalysister.api.facade import ParamExtractor
from idanalysister.api.incremental import IncrementalJob
from idanalysister.api.discovery import (
    DiscoveredCall, DiscoveryGap, DiscoveryReport, DiscoveryScore, DiscoveryTarget, TargetEvidence,
)
from idanalysister.api.reading import load_report, read_report
from idanalysister.api.sharing import RedactedPreview, redacted_preview
from idanalysister.api.workbench import ReviewNote, ReviewSession, ReviewSnapshot, SignaturePreset, migrate_report
from idanalysister.api.paths import BranchDecision, CallPaths, PathCombination, PathEvidence
from idanalysister.api.returns import ReturnPolicy, ReturnStep, ReturnTrace
from idanalysister.api.review import (
    ArgumentChange, ArgumentReview, CoverageGap, EvidenceChange, EvidenceDiff, QueryScope,
)
from idanalysister.api.results import (
    ArgumentResult, ArgumentTrackingResult, BatchFailure, BatchReport, CallSiteResult, ExtractionReport,
)
from idanalysister.compatibility import CompatibilityReport, check_compatibility
from idanalysister.config.schema import build_from_config
from idanalysister.config.portable import CONFIG_VERSION, migrate_config
from idanalysister.conventions.base import EntrySlot
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.templates import (
    AAPCS64,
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
from idanalysister.memory import (
    MemoryEffect, MemoryEvent, MemoryLocation, MemoryPath, MemoryReport, MemoryRequest, MemorySpan, MemorySummary,
)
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
    "CONFIG_VERSION",
    "migrate_report",
    "migrate_config",
    "ExtensionPack",
    "ExtensionRegistry",
    "LocatorSpec",
    "ParamExtractor",
    "BranchDecision",
    "CallPaths",
    "PathCombination",
    "PathEvidence",
    "ReturnPolicy",
    "ReturnTrace",
    "ReturnStep",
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
    "IncrementalJob",
    "BuildComparison",
    "BuildIdentity",
    "BuildMatch",
    "SiteFingerprint",
    "compare_builds",
    "DiscoveredCall",
    "DiscoveryGap",
    "DiscoveryReport",
    "DiscoveryScore",
    "DiscoveryTarget",
    "TargetEvidence",
    "BatchProgress",
    "BatchReport",
    "BatchFailure",
    "ReportStatistics",
    "ReportDiff",
    "QueryScope",
    "read_report",
    "load_report",
    "RedactedPreview",
    "redacted_preview",
    "ReviewSession",
    "ReviewNote",
    "ReviewSnapshot",
    "SignaturePreset",
    "ArgumentReview",
    "EvidenceDiff",
    "EvidenceChange",
    "ArgumentChange",
    "CoverageGap",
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
    "MemoryEffect",
    "MemoryEvent",
    "MemoryLocation",
    "MemoryPath",
    "MemoryReport",
    "MemoryRequest",
    "MemorySpan",
    "MemorySummary",
    "MutatedRegion",
    "Symbolic",
    "UnknownReason",
    "CDECL",
    "AAPCS64",
    "STDCALL",
    "FASTCALL",
    "THISCALL",
    "MS_X64",
    "SYSV_X64",
]

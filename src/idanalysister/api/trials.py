"""Reversible, isolated comparison of helper signatures at one consuming call."""
from __future__ import annotations

from dataclasses import dataclass, replace

from idanalysister.api.facade import ParamExtractor
from idanalysister.api.results import ExtractionReport
from idanalysister.api.returns import ReturnPolicy
from idanalysister.api.workbench import SignaturePreset
from idanalysister.config.portable import check_architecture
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.architecture import architecture_name


@dataclass(frozen=True, slots=True)
class SignatureTrial:
    candidate: SignaturePreset
    before: ExtractionReport
    after: ExtractionReport
    previous_source: str
    candidate_source: str
    affected: tuple[int, ...]

    @property
    def difference(self):
        return self.before.diff_evidence(self.after)

    def to_dict(self) -> dict:
        return dict(type="SignatureTrial", schema_version=1, candidate=self.candidate.to_dict(),
                    previous_source=self.previous_source, candidate_source=self.candidate_source,
                    before=self.before.to_dict(), after=self.after.to_dict(), affected=list(self.affected),
                    difference=self.difference.to_dict())


def preview_signature(extractor: ParamExtractor, call_ea: int, candidate: SignaturePreset, *,
                      func_ea: int | str | None = None, convention=None, num_args: int | None = None,
                      arg_types=None, engine_mode: str | None = None, policy: ReturnPolicy | None = None) -> SignatureTrial:
    """Run both sides with identical budgets and return substitution enabled. Never mutate the live policy."""
    if type(candidate) is not SignaturePreset:
        raise TypeError("expected a SignaturePreset")
    if policy is not None and not isinstance(policy, ReturnPolicy):
        raise TypeError("expected a ReturnPolicy")
    if candidate.types:
        raise ValueError("helper signature trials take an ABI, argument count and return width only")
    revision = extractor._sync_database()
    check_architecture(architecture_name(extractor.port), candidate.abi)
    base = policy or extractor.return_policy or ReturnPolicy()
    helper = candidate.func_ea
    updated = replace(base, signatures={**base.signatures, helper: candidate.as_spec()})
    prototype = extractor.port.get_prototype(helper)
    origin = "missing" if prototype is None else "guessed" if prototype.guessed else "database"

    def source(item):
        if item is None:
            return origin
        if isinstance(item.convention, PrototypeConvention):
            return "guessed" if item.convention.guessed else "database"
        if item.convention is None or item.num_args is None or item.return_size is None:
            return f"partial + {origin}"
        return "explicit"

    with ParamExtractor(port=extractor.port, registry=extractor.registry, max_steps=extractor.max_steps,
                        max_blocks=extractor.max_blocks, max_evidence=extractor.max_evidence,
                        max_candidates=extractor.max_candidates, max_arguments=extractor.max_arguments,
                        analysis_mode=extractor.analysis_mode, engine_mode=extractor.engine_mode) as trial:
        def run(settings):
            trial.return_policy = settings
            return trial.extract_call_report(call_ea, func_ea, convention, num_args, arg_types, trace=True,
                                             engine_mode=engine_mode)

        before, after = run(base), run(updated)
    if revision != extractor._sync_database():
        raise ValueError("database changed during the signature comparison")
    affected = sorted({arg.index for report in (before, after) for arg in report.call_sites[0].arguments
                       if arg.return_trace and any(s.func_ea == helper for s in arg.return_trace.steps)})
    return SignatureTrial(candidate, before, after, source(base.signatures.get(helper)),
                          source(updated.signatures[helper]), tuple(affected))

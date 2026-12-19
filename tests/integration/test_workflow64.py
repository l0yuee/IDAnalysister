"""Real IDA transfer decoding and analyst workflows on isolated self-authored x64 cases."""
import pytest

from idanalysister import (
    SYSV_X64, BuildIdentity, Concrete, DataType, FunctionSpec, MemoryRequest, ParamExtractor, ReturnPolicy,
    ReviewSession, ValueKind, compare_builds, read_report,
)
from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def ex():
    with open_fixture("workflow64"), ParamExtractor() as extractor:
        yield extractor


@pytest.mark.parametrize(("source", "expected"), [
    ("choose_shape", {(640, 360), (360, 640)}),
    ("conditional_shape", {(12, 48), (15, 60)}),
])
def test_common_path_keeps_adjacent_values_together(ex, source, expected):
    (site,) = transfer_sites(source, "read_shape")
    paths = ex.extract_paths(site, convention=SYSV_X64, num_args=2)
    assert {tuple(v.value for v in c.values) for c in paths.combinations} == expected, paths.to_dict()
    assert paths.complete and not paths.is_unique
    assert all(p.origins[0] and p.origins[1] for c in paths.combinations for p in c.paths)
    clipped = ex.extract_paths(site, convention=SYSV_X64, num_args=2, max_combinations=1)
    assert clipped.truncated and not clipped.complete and not clipped.is_unique


def test_bound_return_reaches_raw_and_review(ex):
    (site,) = transfer_sites("bind_result", "read_shape")
    policy = ReturnPolicy({function_ea("add_width"): FunctionSpec(SYSV_X64, 2, 8)})
    with ParamExtractor(return_policy=policy) as refined:
        call = refined.extract_call(site, convention=SYSV_X64, num_args=2, trace=True)
    arg = call.argument(0)
    assert arg.raw_value == Concrete(30)
    assert arg.return_trace.steps[-1].arguments == (Concrete(11), Concrete(19))
    assert read_report(call.to_dict()).call_sites[0] == call


def test_real_partial_field_overwrite(ex):
    (site,) = transfer_sites("join_fields", "read_shape")
    shape = DataType.struct({"x": (0, DataType.integer(2)), "y": (2, DataType.integer(2))}, size=4)
    req = MemoryRequest.argument(0, length_from_arg=1, data_type=shape)
    memory = ex.trace_memory(site, req, convention=SYSV_X64, num_args=2)
    assert memory.raw_value == Concrete(bytes.fromhex("11bbaa44"), ValueKind.BYTES), memory.to_dict()
    assert memory.value.value["x"].value == 0xbb11
    assert memory.value.value["y"].value == 0x44aa
    assert len(memory.paths[0].history()) >= 2


def test_saved_review_with_real_trace_and_partial_job(ex, tmp_path):
    target = function_ea("read_shape")
    report = ex.extract_calls(target, SYSV_X64, 2, trace=True)
    book = ReviewSession("self-authored-x64", architecture="x86_64")
    book.record(report)
    (call,) = transfer_sites("choose_shape", "read_shape")
    book.annotate(target, call, 1, decision="confirmed", comment="two valid dimensions")
    book.select(report.filter(caller_ea=function_ea("choose_shape")), position=(target, call, 1))
    path = tmp_path / "work.json"
    book.save(path)
    reopened = ReviewSession.open(path, database_id="self-authored-x64")
    assert reopened.current.selection.call_count == 1
    assert reopened.current.report == report
    job = ex.start_batch([target], SYSV_X64, 2, trace=True)
    job.step()
    job.cancel()
    reopened.record(job.result())
    assert not reopened.compare().removed and reopened.compare().uncovered
    assert reopened.status(target, call, 1) == "uncovered"


@pytest.mark.parametrize(("source", "expected"), [
    ("via_register", {"read_shape": (9, 3)}),
    ("via_readonly_slot", {"read_shape": (7, 5)}),
    ("via_writable_slot", {}),
    ("via_choices", {"read_shape": (2, 5), "add_width": (23, 35)}),
])
def test_indirect_transfer_keeps_target_context(ex, source, expected):
    known = {function_ea(name): values for name, values in expected.items()}
    report = ex.discover_calls(
        function_ea(source), analyze=True,
        signatures={ea: FunctionSpec(SYSV_X64, len(values), 8) for ea, values in known.items()},
    )
    (site,) = report.call_sites
    assert site.indirect and not report.truncated
    assert {target.func_ea for target in site.targets} == set(known), report.to_dict()
    assert site.complete == bool(known), report.to_dict()
    assert bool(site.unresolved) != site.complete
    score = report.score({site.call_ea: tuple(known)})
    assert len(score.matched) == len(known) and not score.unexpected and not score.missing
    for target in site.targets:
        assert target.evidence[0].origin_eas
        assert target.result and target.result.func_ea == target.func_ea, target.to_dict()
        assert tuple(a.raw_value.value for a in target.result.arguments) == known[target.func_ea]


def test_incremental_resume_and_stable_fingerprints(ex, tmp_path):
    target = function_ea("read_shape")
    options = dict(database_id="x64-shapes", profile_id="scalar-2", trace=True)
    job = ex.start_incremental([target], SYSV_X64, 2, **options)
    while job.progress.completed_sites < 2:
        assert job.step()
    job.cancel()
    path = tmp_path / "prefix.json"
    job.save_checkpoint(path)
    resume = ex.start_incremental([target], SYSV_X64, 2, **options, checkpoint=path)
    after = resume.run()
    assert resume.reused_sites == 2
    full = ex.extract_batch([target], SYSV_X64, 2, trace=True)
    assert after == full
    features = ex.fingerprint_calls(after)
    assert len(features) == full.call_count
    build = BuildIdentity("shapes", "test-build-1", 0)
    comparison = compare_builds(full, after, before_build=build, after_build=build,
                                before_fingerprints=features, after_fingerprints=features)
    assert comparison.mapping == {k: k for k in features}
    assert not comparison.changed and not comparison.uncovered

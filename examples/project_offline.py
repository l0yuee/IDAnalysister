"""Create a private bilingual v3 project from the synthetic two-branch example."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from idanalysister import (
    FASTCALL, BuildIdentity, MemoryRequest, ParamExtractor, ReviewProject, ReviewSession, compare_memory, inspect_call,
)

if __package__:
    from .review_offline import CALL, RECEIVER, fixture
else:
    from review_offline import CALL, RECEIVER, fixture


def run(folder: Path):
    """No network, sample files or IDA installation required."""
    folder.mkdir(parents=True, exist_ok=False)
    options = dict(convention=FASTCALL, num_args=2)
    request = MemoryRequest.argument(0, length_from_arg=1)
    position = RECEIVER, CALL, 0
    book = ReviewSession("tutorial", architecture="x86")
    project = ReviewProject(book)
    with ParamExtractor(fixture()) as ex:
        report = ex.extract_calls(RECEIVER, **options, trace=True)
        book.record(report, revision_id="r1")
        book.set_build(BuildIdentity("tutorial", "original", 0), ex.fingerprint_calls(report))
        project.attach(inspect_call(ex, CALL, **options, request=request), extractor=ex)
        project.attach(compare_memory(ex, 0x1000, CALL, request, **options), extractor=ex)
        project.attach(ex.extract_paths(CALL, **options), extractor=ex)
        project.attach(ex.discover_calls(0x1000), extractor=ex)
        book.annotate(*position, decision="confirmed", comment="Two argument pairs preserved", tags=("length",))
        project.save(folder / "initial.json")
        # Clone the case before another analyst adds a different assessment.
        peer = ReviewProject.open(folder / "initial.json", database_id="tutorial", revision_id="r1")
        peer.session.annotate(*position, decision="needs_review", comment="Check branch feasibility")
        packet = peer.opinions("reviewer-B", [position])
        preview = project.preview_merge(packet)
        if not preview["rows"][0]["conflict"]:
            raise RuntimeError("expected two independent assessments")
        project.merge(packet)
        project.save(folder / "case.json")
        # Losing an explicit ABI changes the evidence even if the numbers are unchanged.
        updated = ReviewSession("tutorial-rebuilt", architecture="x86")
        updated.record(ex.extract_calls(RECEIVER, num_args=2, trace=True))
        updated.set_build(BuildIdentity("tutorial", "revised", 0), ex.fingerprint_calls(updated.current.report))
        comparison = ReviewProject(updated)
        comparison.archive("previous", project)
        matches = updated.compare_build(comparison.reference("previous").session)
        matches.export_json(folder / "candidates.json")
        comparison.save(folder / "revised.json")
    offline = ReviewProject.open(folder / "case.json")
    offline.export_html(folder / "review.html")
    offline.export_html(folder / "review.zh-CN.html", language="zh-CN")
    (folder / "counts.json").write_text(json.dumps(offline.redacted(), indent=2) + "\n", encoding="utf-8")
    print(json.dumps(offline.overview(), sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="new private output directory")
    run(parser.parse_args().folder)

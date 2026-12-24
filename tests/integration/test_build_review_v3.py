"""Only the bundled pair of normal, freestanding example sources is analyzed."""
import shutil

import pytest

from benchmarks.build_review import run

pytestmark = pytest.mark.requires_ida


def test_changed_builds_have_no_automatic_mismatch():
    pytest.importorskip("idapro")
    if shutil.which("clang") is None:
        pytest.skip("needs Clang for 32-bit COFF fixtures")
    case = run()["result"]
    assert case["before"] == case["after"] == 5
    assert case["automatic"]["wrong"] == 0
    assert case["candidates"]["eligible"] == 4
    assert case["reviewed"]["correct"] == 4 and case["reviewed"]["wrong"] == 0
    assert case["reviewed"]["added"] == case["reviewed"]["removed"] == 1
    assert case["undo"]["restored"]

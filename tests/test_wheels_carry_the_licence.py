"""Each wheel carries the licence, word for word.

The BUSL asks that the licence be displayed on every copy of the work, and its
parameters — the Change Date, the Additional Use Grant — are in the file, not in
the `License: BUSL-1.1` metadata line. The two wheels are built from
subdirectories (`python/` by maturin, `integrations/nazelo/` by setuptools),
which see no file above them, so each holds a copy that the build includes.
A copy that drifts from the repository's licence would ship other terms.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("package_dir", ["python", "integrations/nazelo"])
def test_the_licence_beside_each_package_is_the_repositorys(package_dir):
    copy = ROOT / package_dir / "LICENSE"
    assert copy.is_file(), f"{package_dir}/LICENSE is missing: its wheel would ship without the licence"
    assert copy.read_bytes() == (ROOT / "LICENSE").read_bytes(), (
        f"{package_dir}/LICENSE differs from LICENSE: copy it again"
    )

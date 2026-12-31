"""Shared fixtures: where the two verifier binaries are."""

from __future__ import annotations

import os
import pathlib
import shutil

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def find_binary(name: str, env_var: str, tree: pathlib.Path, prefer_tree: bool) -> str | None:
    """Locate a verifier binary.

    `prefer_tree` for pimatika-cli: an installed copy on PATH can be older than
    the source under test, and a test that runs last month's binary reports on
    last month's code.
    """
    override = os.environ.get(env_var)
    if override and pathlib.Path(override).exists():
        return override
    built = [tree / "target" / p / name for p in ("release", "debug")]
    if prefer_tree:
        for candidate in built:
            if candidate.exists():
                return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    for candidate in built:
        if candidate.exists():
            return str(candidate)
    return None


def litatoli_checkout() -> pathlib.Path:
    """A litatoli checkout beside this one, or one folder away."""
    beside = REPO.parent / "litatoli"
    away = sorted(REPO.parent.parent.glob("*/litatoli"))
    return next((p for p in [beside, *away] if (p / "Cargo.toml").exists()), beside)


@pytest.fixture(scope="session")
def binaries():
    """Both verifier binaries, or a skip that says exactly what is missing.

    litatoli lives in a sibling repository that a pimatika checkout does not
    contain, so its absence is a legitimate
    state — but it is reported, never passed over in silence.
    """
    pimatika = find_binary("pimatika-cli", "PIMATIKA_CLI", REPO, prefer_tree=True)
    litatoli = find_binary(
        "litatoli", "LITATOLI_BIN", litatoli_checkout(),
        prefer_tree=False,
    )
    missing = [n for n, p in (("pimatika-cli", pimatika), ("litatoli", litatoli)) if not p]
    if missing:
        pytest.skip(
            f"the demo's verifiers are not built: {', '.join(missing)}. "
            "Build them (cargo build --release in pimatika and in litatoli) "
            "or point PIMATIKA_CLI / LITATOLI_BIN at them."
        )
    return {"pimatika": pimatika, "litatoli": litatoli}

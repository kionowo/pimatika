"""What ships, and what the public repository shows, names only published products.

The evidence log once defaulted to a directory named after a product that is
not published, so every project that ran `check` grew it, and the docs, the
.gitignore and the crate metadata named that product too.
"""

from __future__ import annotations

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNPUBLISHED = re.compile(r"jagora|talasala|mokili", re.IGNORECASE)
# The tests that guard against the old names have to spell them.
ALLOWED = {
    "tests/test_no_unpublished_names.py",
    "cli/tests/cli_contract.rs",
}


def _tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    return [f for f in out.splitlines() if not f.startswith("graft/")]


def test_no_tracked_file_names_an_unpublished_product():
    offenders = []
    for rel in _tracked_files():
        if rel in ALLOWED:
            continue
        path = ROOT / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if UNPUBLISHED.search(line):
                offenders.append(f"{rel}:{n}: {line.strip()[:120]}")
    assert not offenders, "\n".join(offenders)


def test_the_cli_and_the_binding_default_to_the_same_dot_pimatika_log():
    cli = (ROOT / "cli/src/main.rs").read_text(encoding="utf-8")
    binding = (ROOT / "python/src/lib.rs").read_text(encoding="utf-8")
    default = ".pimatika/evidence/pimatika-egress.jsonl"
    assert f'PathBuf::from("{default}")' in cli
    assert f'DEFAULT_EVIDENCE_LOG: &str = "{default}";' in binding

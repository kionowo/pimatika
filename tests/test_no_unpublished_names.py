"""What ships, and what the public repository shows, names only published products.

The evidence log once defaulted to a directory named after a product that is
not published, so every project that ran `check` grew it, and the docs, the
.gitignore and the crate metadata named that product too.
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
# The SHA-256 of each unpublished name, lowercased. The names themselves are
# not written here: a guard that spells them publishes them.
UNPUBLISHED_SHA256 = frozenset({
    "172bcf3b4fee1ba84f42846a7b2d81e2a22ba13fafb9d649c3970a7ee75ea8c4",
    "ad6b45aeb44ad0584c181b94b07f0700de7fb9aa9edea65777a0913c0f9ee9f1",
    "7e5d6c602f5bff314e981d17d1cecdb1c9cc7612ea6ee7cf9436eb447636e83f",
})
# A test that guards against an old name may have to spell it.
ALLOWED = {
    "cli/tests/cli_contract.rs",
}
_WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def listed_words(line: str, digests: frozenset = UNPUBLISHED_SHA256) -> list[str]:
    """The words of *line*, lowercased, whose SHA-256 is in *digests*.

    A word is a run of letters and digits, so a name is found inside an
    identifier (`name_suffix`, `NAME.x`). A hyphenated run is tried whole and
    by every contiguous slice of its parts, so a hyphenated name is found
    inside a longer one."""
    found = []
    for match in _WORD.finditer(line.lower()):
        parts = match.group().split("-")
        for i in range(len(parts)):
            for j in range(i + 1, len(parts) + 1):
                word = "-".join(parts[i:j])
                if hashlib.sha256(word.encode()).hexdigest() in digests:
                    found.append(word)
    return found


def test_the_matcher_finds_a_listed_word_wherever_it_sits():
    digests = frozenset(hashlib.sha256(w.encode()).hexdigest() for w in ("alpha", "beta-gamma"))
    assert listed_words("ALPHA_TOLERANCE=1 x.Alpha", digests) == ["alpha", "alpha"]
    assert listed_words("see the beta-gamma-client repo", digests) == ["beta-gamma"]
    assert listed_words("alphabet beta gamma", digests) == []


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
            if listed_words(line):
                offenders.append(f"{rel}:{n}: {line.strip()[:120]}")
    assert not offenders, "\n".join(offenders)


def test_the_cli_and_the_binding_default_to_the_same_dot_pimatika_log():
    cli = (ROOT / "cli/src/main.rs").read_text(encoding="utf-8")
    binding = (ROOT / "python/src/lib.rs").read_text(encoding="utf-8")
    default = ".pimatika/evidence/pimatika-egress.jsonl"
    assert f'PathBuf::from("{default}")' in cli
    assert f'DEFAULT_EVIDENCE_LOG: &str = "{default}";' in binding

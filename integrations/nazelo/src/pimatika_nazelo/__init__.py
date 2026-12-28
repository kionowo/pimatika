"""pimatika-nazelo — push a signed permit's destinations down to the kernel.

The v2 enforcement path closes the cooperative-bypass gap by making the
allow-list unbypassable. Both halves already existed and neither knew about the
other: Pimatika owns the signed manifest, naZelo owns the eBPF allow-list that
fails closed. This package is the join.

Entry point:

    from pimatika_nazelo import permit_to_nazelo_rules, describe

    rules, translation = permit_to_nazelo_rules(open("permit.yaml").read())
    print(describe(translation))     # what the kernel takes, and what it cannot

VERIFY FIRST. The allow-list is derived from a document that must be signed:
programming a kernel filter from an unverified YAML would let anyone who can
edit the file widen the sandbox — the exact property the permit exists to prevent.
``permit_to_nazelo_rules`` therefore verifies through the ``pimatika`` binding before
it reads a single contract, and refuses to run at all when that binding is
absent rather than trusting the file. ``verify=False`` exists for tests and says
so in its name.
"""

from __future__ import annotations

from typing import Any

from pimatika_nazelo.translate import (
    EgressTarget,
    Residue,
    Translation,
    contracts_to_targets,
    describe,
    translation_to_nazelo_rules,
)

__version__ = "0.1.3"
__all__ = [
    "EgressTarget",
    "Residue",
    "Translation",
    "permit_to_targets",
    "permit_to_nazelo_rules",
    "contracts_to_targets",
    "describe",
    "translation_to_nazelo_rules",
]

DEFAULT_POLICY_KEY = ("runtime_capabilities", "network_egress", "default_policy")


class PermitNotVerified(RuntimeError):
    """The manifest was not verified, so nothing may be derived from it."""


def _verify(permit_yaml: str, signing_key_hex: str | None) -> None:
    """Refuse anything the pimatika loader refuses.

    Uses the enforcer's own constructor for its side effect: it runs
    ``WorkloadPermit::load_and_verify``, which checks the keyed-BLAKE3 signature, rejects a
    draft contract still carrying ``HUMAN_REQUIRED`` placeholders, and requires
    ``default_policy: DENY``. ``audit=False`` because nothing is being judged
    here — no decision is taken, so no evidence record should be written.
    """
    try:
        from pimatika import PimatikaEnforcer  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - environment-dependent
        raise PermitNotVerified(
            "the `pimatika` binding is not installed, so this permit cannot be "
            "verified. Refusing to derive a kernel allow-list from an unverified "
            "manifest: `pip install pimatika` (CPython 3.12–3.14), or "
            "pass verify=False if you are testing the translation itself."
        ) from exc

    PimatikaEnforcer(permit_yaml, signing_key_hex, False, None)


def _engine_host_resolver() -> Any:
    """The engine's host resolution, or None without a binding that has it —
    in which case only a host nothing can rewrite compiles."""
    try:
        from pimatika import resolve_target_host  # type: ignore[import-not-found]
    except ImportError:
        return None
    return resolve_target_host


def permit_to_targets(
    permit_yaml: str,
    *,
    verify: bool = True,
    signing_key_hex: str | None = None,
) -> Translation:
    """Verify a permit, then compile its usage contracts into destinations."""
    import yaml

    if verify:
        _verify(permit_yaml, signing_key_hex)

    permit: dict[str, Any] = yaml.safe_load(permit_yaml) or {}

    # Checked again here even though load_and_verify enforces it: this function
    # is also reachable with verify=False, and an allow-list built from a
    # manifest whose default policy is ALLOW would describe permissions the
    # contracts never granted.
    node: Any = permit
    for key in DEFAULT_POLICY_KEY:
        node = (node or {}).get(key) if isinstance(node, dict) else None
    if node != "DENY":
        raise ValueError(
            f"permit default_policy is {node!r}, expected 'DENY' — an allow-list "
            f"derived from a permissive manifest would not be one"
        )

    contracts = (permit.get("intent_profile") or {}).get("usage_contracts") or ()
    return contracts_to_targets(contracts, resolve_host=_engine_host_resolver())


def permit_to_nazelo_rules(
    permit_yaml: str,
    *,
    verify: bool = True,
    signing_key_hex: str | None = None,
) -> tuple[list[Any], Translation]:
    """Verified permit → ``(nazelo NetworkRule list, Translation)``.

    The translation comes back with the rules on purpose. The rules alone say
    where the workload may connect; only the translation says what the kernel
    could not take on — methods, payload ceilings, purpose, data class — and
    which contracts did not compile.
    """
    translation = permit_to_targets(
        permit_yaml, verify=verify, signing_key_hex=signing_key_hex
    )
    return translation_to_nazelo_rules(translation), translation

"""``python -m pimatika_nazelo.sandbox <permit.yaml> "<command>"`` — run a
command under the permit's kernel allow-list, port and transport included. The
command is one argument, quoted as a whole.

``nazelo run --allow host`` cannot carry a signed contract: it grants 80 and
443 over TCP and UDP whatever the contract said (see ``__main__``). Reducing
each rule to ``--allow r.value`` therefore widened ``host:443/TCP`` to
``host:{80,443}/{TCP,UDP}``. This builds the sandbox profile from the
``NetworkRule`` objects themselves, the way ``nazelo run`` builds its own, so
what the kernel programs is exactly what was signed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from pimatika_nazelo import PermitNotVerified, permit_to_nazelo_rules


def sandbox_profile(rules: list[Any], *, timeout: int, capabilities: frozenset[str]):
    """The TL2 profile ``nazelo run`` would build, carrying ``rules`` unchanged."""
    from nazelo.tokens import SandboxProfile, TrustLevel

    return SandboxProfile(
        trust_level=TrustLevel.CONTAINED,
        capabilities=capabilities | {"egress"},
        ttl_seconds=timeout + 60,
        owner="pimatika-nazelo",
        network_rules=tuple(rules),
    )


def run(
    permit_yaml: str,
    command: str,
    *,
    workspace: pathlib.Path,
    timeout: int = 120,
    capabilities: frozenset[str] = frozenset({"exec"}),
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Run ``command`` under the verified permit's rules; ``nazelo run --json``'s shape."""
    from nazelo.backends import TrustLevel2Backend
    from nazelo.ebpf_egress import EbpfEgressController
    from nazelo.protocols import ExecutionRequest, NullEvidenceRecorder
    from nazelo.tokens import issue_token, new_execution_profile

    rules, translation = permit_to_nazelo_rules(permit_yaml, signing_key_hex=signing_key_hex)
    if not translation.enforceable:
        raise ValueError("the permit compiles to no kernel rule; nothing to attach")
    reason = EbpfEgressController.unavailable_reason()
    if reason is not None:
        raise RuntimeError(f"egress cannot be enforced here [{reason[0]}]: {reason[1]}")

    profile = new_execution_profile(
        sandbox_profile(rules, timeout=timeout, capabilities=capabilities)
    )
    backend = TrustLevel2Backend(
        workspace_path=workspace,
        token=issue_token(profile),
        profile=profile,
        egress_controller=EbpfEgressController(NullEvidenceRecorder()),
        run_id=None,
    )
    if not backend.is_available():
        raise RuntimeError("the TL2 backend is not available here")
    result = backend.execute(ExecutionRequest(command=command, timeout=timeout))
    return {
        "run_id": backend._run_id,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "backend": result.backend_name,
        "verified": result.verified,
        "reason": result.reason.value if result.reason else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pimatika_nazelo.sandbox",
        description="Run a command under a signed permit's kernel allow-list.",
    )
    parser.add_argument("permit", type=pathlib.Path)
    parser.add_argument("command", help="the command to sandbox, one string")
    parser.add_argument("-w", "--workspace", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("-c", "--capability", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--key", dest="signing_key_hex", default=None)
    args = parser.parse_args(argv)

    try:
        out = run(
            args.permit.read_text(encoding="utf-8"),
            args.command,
            workspace=args.workspace,
            timeout=args.timeout,
            capabilities=frozenset(args.capability or ["exec"]),
            signing_key_hex=args.signing_key_hex,
        )
    except (PermitNotVerified, OSError, ValueError, RuntimeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

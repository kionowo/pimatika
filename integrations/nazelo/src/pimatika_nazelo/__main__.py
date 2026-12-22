"""``python -m pimatika_nazelo <permit.yaml>`` — what the kernel would take, and how.

Prints the translation, then the exact ``nazelo run`` invocation that carries it —
or the reason one cannot be written faithfully.

That second half exists because the CLI form is **lossy**. ``nazelo run --allow
host`` calls ``NetworkRule.allow_domain(host)`` with no ports and no transport,
which grants 80 AND 443 over TCP AND UDP. A contract for ``https://host`` signed
443/TCP: the line would also open plain HTTP on 80 and QUIC-style UDP on both.
So a line is printed only when the rules it would program are EXACTLY the
manifest's — compared rule by rule, not by eye — and otherwise this refuses and
points at ``python -m pimatika_nazelo.sandbox``, where port and transport survive. The
``--allow`` syntax carries neither, so in practice that is every manifest; the
comparison is what keeps it honest if naZelo's defaults ever change.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

from pimatika_nazelo import PermitNotVerified, permit_to_targets, describe

# What `nazelo run --allow <host>` programs for each host: `allow_domain(host)`
# with no ports (80 and 443) and no transport ("any": TCP and UDP).
_CLI_PORTS = (80, 443)
_CLI_TRANSPORTS = ("tcp", "udp")

Rule = tuple[str, int, str]  # (host, port, transport)


def _expand(transport: str) -> tuple[str, ...]:
    return _CLI_TRANSPORTS if transport == "any" else (transport,)


def effective_cli_rules(hosts: list[str]) -> set[Rule]:
    """Every (host, port, transport) a `--allow <host> …` line would admit."""
    return {(h, p, t) for h in hosts for p in _CLI_PORTS for t in _CLI_TRANSPORTS}


def manifest_rules(translation) -> set[Rule]:
    """Every (host, port, transport) the signed contracts admit."""
    return {
        (t.host, t.port, tr)
        for t in translation.targets
        for tr in _expand(t.transport)
    }


def _nazelo_run_line(translation, command: str) -> tuple[str | None, str | None]:
    """``(invocation, refusal)`` — exactly one of the two is not None."""
    hosts = sorted({t.host for t in translation.targets})
    granted, signed = effective_cli_rules(hosts), manifest_rules(translation)
    if granted != signed:
        extra = sorted(granted - signed)
        missing = sorted(signed - granted)
        lines = [
            "no faithful `nazelo run` line: `--allow <host>` grants ports 80 and 443 over "
            "TCP and UDP, and carries no other port or transport."
        ]
        if extra:
            lines.append(
                "it would ALSO grant: " + ", ".join(f"{h}:{p}/{t}" for h, p, t in extra)
            )
        if missing:
            lines.append(
                "it would NOT grant: " + ", ".join(f"{h}:{p}/{t}" for h, p, t in missing)
            )
        lines.append(
            "Run it with the launcher instead, which hands naZelo the compiled rules\n"
            "with their port and transport:\n"
            f'    python -m pimatika_nazelo.sandbox permit.yaml "{command}"\n'
            "or, from Python, `pimatika_nazelo.sandbox.run(permit_yaml, command, ...)`."
        )
        return None, "\n".join(lines)

    allows = " ".join(f"--allow {h}" for h in hosts)
    return f'nazelo run "{command}" --trust-level 2 -c exec -c egress {allows}', None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pimatika_nazelo",
        description="Compile a signed permit into a naZelo egress allow-list and show it.",
    )
    parser.add_argument("permit", type=pathlib.Path, help="path to the signed permit")
    parser.add_argument(
        "--command",
        default="your-workload",
        help="the command the printed `nazelo run` line would sandbox",
    )
    parser.add_argument(
        "--key",
        dest="signing_key_hex",
        default=None,
        help="64-hex keyed-BLAKE3 signing key (default: LITATOLI_SIGNING_KEY / key file)",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="skip signature verification — for inspecting a draft, never for attaching",
    )
    args = parser.parse_args(argv)

    try:
        translation = permit_to_targets(
            args.permit.read_text(encoding="utf-8"),
            verify=not args.no_verify,
            signing_key_hex=args.signing_key_hex,
        )
    except PermitNotVerified as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1

    if args.no_verify:
        print("!! --no-verify: this translation is derived from an UNVERIFIED "
              "manifest and must not be attached to a sandbox.\n", file=sys.stderr)

    print(describe(translation))

    if not translation.enforceable:
        print(
            "\nnothing to attach: an empty allow-list is a deny-all in naZelo, so "
            "this would cut the workload off entirely rather than constrain it.",
            file=sys.stderr,
        )
        return 1

    line, refusal = _nazelo_run_line(translation, args.command)
    print()
    if refusal:
        print(refusal, file=sys.stderr)
        return 1
    print(line)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

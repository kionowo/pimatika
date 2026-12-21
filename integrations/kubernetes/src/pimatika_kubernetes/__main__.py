"""``python -m pimatika_kubernetes permit.yaml -n NS -l app=infer`` — write the policy.

Prints the YAML on stdout, ready for ``kubectl apply -f -``, and on stderr what
stays enforced in-process and what was left out. Exit status:

* 0 — the policy asked for was written;
* 1 — it was not (a hostname for ``--format kubernetes``, or nothing compiled);
* 2 — the permit did not verify, or the arguments are wrong.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

import yaml

from pimatika_kubernetes import DEFAULT_DNS_SELECTOR, permit_to_policies
from pimatika_nazelo import PermitNotVerified, describe


def _labels(pairs: list[str], flag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise SystemExit(f"{flag} takes key=value, got {pair!r}")
        out[key] = value
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m pimatika_kubernetes",
        description="Write a signed permit's egress as a CiliumNetworkPolicy or a NetworkPolicy.")
    p.add_argument("permit", type=pathlib.Path)
    p.add_argument("-n", "--namespace", required=True)
    p.add_argument("-l", "--selector", action="append", default=[], metavar="KEY=VALUE",
                   help="a label of the workload's pods (repeat for several)")
    p.add_argument("--name", default="pimatika-egress", help="the policy's name")
    p.add_argument("--format", choices=("cilium", "kubernetes"), default="cilium")
    p.add_argument("--dns-selector", action="append", default=[], metavar="KEY=VALUE",
                   help="labels of the cluster resolver's pods, Cilium form "
                        "(default: kube-system's kube-dns)")
    p.add_argument("--signing-key-hex", default=None,
                   help="the permit's MAC key (default: litatoli's key resolution)")
    args = p.parse_args(argv)

    selector = _labels(args.selector, "--selector")
    if not selector:
        p.error("--selector is required: an empty selector picks every pod in the namespace")
    dns = _labels(args.dns_selector, "--dns-selector") or DEFAULT_DNS_SELECTOR

    try:
        export = permit_to_policies(
            args.permit.read_text(encoding="utf-8"), namespace=args.namespace,
            pod_selector=selector, name=args.name, dns_selector=dns,
            signing_key_hex=args.signing_key_hex)
    except (PermitNotVerified, ValueError, RuntimeError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2

    print(describe(export.translation), file=sys.stderr)
    for item in export.left_out:
        # A name is left out of the NetworkPolicy only; the CiliumNetworkPolicy
        # carries it as an FQDN rule. Printing it under `--format cilium` said a
        # destination was missing from the policy that holds it.
        if args.format == "cilium" and item.reason == "hostname_needs_fqdn_policy":
            continue
        print(f"left out [{item.reason}]: {item.message}", file=sys.stderr)

    policy = export.cilium if args.format == "cilium" else export.kubernetes
    if policy is None:
        print(f"no {args.format} policy written", file=sys.stderr)
        return 1
    sys.stdout.write(yaml.safe_dump(policy, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

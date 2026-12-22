"""Measure whether a permit's egress targets keep a stable IP set.

naZelo resolves domain names once, at attach time (`network_rules.resolve_rules`),
and programs the eBPF allow-list with the addresses it got. If a target's
address set moves during the run, the sandbox starts dropping traffic the permit
allows — a failure, not a breach, but one that would surface as an
inexplicable outage.

This samples the candidate targets repeatedly and reports, per host, how many
distinct address sets were seen. One set means pin-at-attach is enough. Several
means the translator needs a re-resolve loop. Zero means the host never
answered and the run says nothing about it — failed lookups are counted apart
(`failed_samples`, `failure_kinds`) precisely so they cannot be mistaken for a
stable answer.

Usage: python tools/measure_egress_dns_drift.py [samples] [interval_seconds]

A 15-minute pass on 2026-07-31 (90 samples, 10 s) found every inference
endpoint stable and only github.com — the control — drifting. One resolver,
one vantage point, one quarter of an hour: enough to size the problem, not
enough to sell a property. Re-run over a working day before it becomes a
claim.
"""

import json
import socket
import sys
import time

HOSTS = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.deepseek.com",
    "api.x.ai",
    "github.com",          # control: a host every sandbox already allows
    "pypi.org",            # control
]


def resolve(host: str) -> tuple[frozenset[str] | None, str | None]:
    """The address set for `host`, or the kind of failure if the lookup failed.

    A failure returns `(None, "gaierror")`. It is deliberately NOT an address
    set: a failed lookup is the absence of a measurement, and counting it as
    one made a host whose every lookup failed report a single distinct set —
    that is, `"stable": true` about a host nothing was ever learned from.
    """
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        return None, exc.__class__.__name__
    return frozenset(info[4][0] for info in infos), None


def main() -> int:
    samples = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    interval = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0

    seen: dict[str, dict[frozenset[str], int]] = {h: {} for h in HOSTS}
    failures: dict[str, dict[str, int]] = {h: {} for h in HOSTS}

    for i in range(samples):
        for host in HOSTS:
            addrs, error = resolve(host)
            if error is not None:
                failures[host][error] = failures[host].get(error, 0) + 1
            else:
                seen[host][addrs] = seen[host].get(addrs, 0) + 1
        if i < samples - 1:
            time.sleep(interval)

    report = {}
    for host in HOSTS:
        sets = seen[host]
        union = sorted({a for s in sets for a in s})
        failed = sum(failures[host].values())
        report[host] = {
            "distinct_address_sets": len(sets),
            "union_size": len(union),
            # Exactly one address set was ever seen — which also requires that
            # one was seen at all. A host with no successful lookup scores 0
            # sets and is not stable; it is unmeasured.
            "stable": len(sets) == 1,
            "samples_resolved": samples - failed,
            "failed_samples": failed,
            "failure_kinds": sorted(failures[host]),
            "addresses_union": union,
        }
    print(json.dumps({
        "samples": samples,
        "interval_seconds": interval,
        "window_seconds": samples * interval,
        "hosts": report,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

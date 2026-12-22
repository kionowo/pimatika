"""What the DNS-drift measurement is allowed to conclude.

`tools/measure_egress_dns_drift.py` answers one question: can nazelo resolve a
permit's egress targets once, at attach time, and program the eBPF allow-list with
what it got? If an address set moves during a run, the sandbox starts dropping
traffic the permit allows.

Its output is read as evidence — the docstring already cites a 15-minute pass
from 2026-07-31. A measurement tool that reports the wrong thing is worse than
no tool, because the number gets quoted.

The network is stubbed at the standard-library boundary (`socket.getaddrinfo`),
never inside the tool. Stubbing the tool's own functions would test the stub.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import socket
import sys

import pytest

_TOOL = (
    pathlib.Path(__file__).resolve().parent.parent
    / "tools"
    / "measure_egress_dns_drift.py"
)


def _load():
    spec = importlib.util.spec_from_file_location("egress_dns_drift", _TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def tool():
    return _load()


def _answers(*addresses):
    """A getaddrinfo return value: only field 4[0], the address, is read."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443)) for a in addresses]


def _run(tool, monkeypatch, hosts, answers_per_sample, samples, interval=0.0):
    """Drive main() the way the shell does, with DNS replaced by a script.

    `answers_per_sample` maps a host to the list of answers it gives, one per
    sample; an OSError instance in that list is raised instead.
    """
    calls = {h: 0 for h in hosts}
    slept = []

    def fake_getaddrinfo(host, port, **kwargs):
        i = calls[host]
        calls[host] += 1
        answer = answers_per_sample[host][min(i, len(answers_per_sample[host]) - 1)]
        if isinstance(answer, OSError):
            raise answer
        return answer

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(tool.time, "sleep", lambda s: slept.append(s))
    monkeypatch.setattr(tool, "HOSTS", list(hosts))
    monkeypatch.setattr(
        sys, "argv", ["measure_egress_dns_drift.py", str(samples), str(interval)]
    )

    out = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a))))
    assert tool.main() == 0
    return json.loads("\n".join(out)), slept


# ── What "stable" is allowed to mean ────────────────────────────────────────


def test_a_host_answering_identically_is_stable(tool, monkeypatch):
    report, _ = _run(
        tool,
        monkeypatch,
        ["api.example.com"],
        {"api.example.com": [_answers("1.2.3.4", "1.2.3.5")]},
        samples=5,
    )
    host = report["hosts"]["api.example.com"]
    assert host["stable"] is True
    assert host["distinct_address_sets"] == 1
    assert host["addresses_union"] == ["1.2.3.4", "1.2.3.5"]


def test_a_host_whose_addresses_move_is_not_stable(tool, monkeypatch):
    # The failure this tool exists to detect: pin-at-attach would program the
    # first set and start dropping traffic to the second.
    report, _ = _run(
        tool,
        monkeypatch,
        ["drifts.example.com"],
        {"drifts.example.com": [_answers("1.2.3.4"), _answers("9.9.9.9")]},
        samples=4,
    )
    host = report["hosts"]["drifts.example.com"]
    assert host["stable"] is False
    assert host["distinct_address_sets"] == 2
    assert host["addresses_union"] == ["1.2.3.4", "9.9.9.9"]


def test_reordered_answers_are_the_same_address_set(tool, monkeypatch):
    # Resolvers rotate the order of a multi-address answer on nearly every
    # query — that is what round-robin DNS IS. An order-sensitive comparison
    # would report every multi-homed host as drifting, and the conclusion
    # "the translator needs a re-resolve loop" would be drawn from nothing.
    report, _ = _run(
        tool,
        monkeypatch,
        ["rr.example.com"],
        {
            "rr.example.com": [
                _answers("1.1.1.1", "2.2.2.2", "3.3.3.3"),
                _answers("3.3.3.3", "1.1.1.1", "2.2.2.2"),
                _answers("2.2.2.2", "3.3.3.3", "1.1.1.1"),
            ]
        },
        samples=6,
    )
    host = report["hosts"]["rr.example.com"]
    assert host["stable"] is True, "round-robin ordering was read as drift"
    assert host["distinct_address_sets"] == 1


def test_duplicate_answers_do_not_inflate_the_address_set(tool, monkeypatch):
    # getaddrinfo returns one row per (family, socktype, proto), so the same
    # address legitimately appears several times in one answer.
    report, _ = _run(
        tool,
        monkeypatch,
        ["dup.example.com"],
        {"dup.example.com": [_answers("1.1.1.1", "1.1.1.1", "2.2.2.2")]},
        samples=2,
    )
    host = report["hosts"]["dup.example.com"]
    assert host["union_size"] == 2
    assert host["addresses_union"] == ["1.1.1.1", "2.2.2.2"]


# ── A host that was never measured is not a finding ─────────────────────────


def test_a_host_that_never_resolves_is_not_reported_as_stable(tool, monkeypatch):
    # The one that matters. A host whose every lookup fails produced exactly one
    # distinct "address set" — the error sentinel — and so read as stable:
    # `"stable": true` on a host nothing was ever learned about, in a report
    # written to be quoted.
    report, _ = _run(
        tool,
        monkeypatch,
        ["gone.example.com"],
        {"gone.example.com": [socket.gaierror("Name or service not known")]},
        samples=5,
    )
    host = report["hosts"]["gone.example.com"]
    assert host["stable"] is False, "a host that never resolved was called stable"
    assert host["distinct_address_sets"] == 0
    assert host["failed_samples"] == 5
    assert host["addresses_union"] == [], "an error leaked into the address list"


def test_a_resolver_hiccup_does_not_erase_a_stable_measurement(tool, monkeypatch):
    # The other side of it: one failed lookup out of many is a resolver
    # problem, not DNS drift. Counting it as a second address set would report
    # a stable host as drifting and send someone to build a re-resolve loop
    # that nothing needed.
    report, _ = _run(
        tool,
        monkeypatch,
        ["flaky.example.com"],
        {
            "flaky.example.com": [
                _answers("1.2.3.4"),
                socket.gaierror("temporary failure"),
                _answers("1.2.3.4"),
                _answers("1.2.3.4"),
            ]
        },
        samples=4,
    )
    host = report["hosts"]["flaky.example.com"]
    assert host["stable"] is True, "one failed lookup was counted as drift"
    assert host["distinct_address_sets"] == 1
    assert host["failed_samples"] == 1
    assert host["failure_kinds"] == ["gaierror"]


def test_a_failure_is_named_by_kind_not_swallowed(tool, monkeypatch):
    # The tool must survive one bad host for a fifteen-minute run to finish at
    # all — but survival is not silence. Which failure it was decides whether
    # the answer is "fix DNS" or "the host is gone".
    report, _ = _run(
        tool,
        monkeypatch,
        ["a.example.com", "b.example.com"],
        {
            "a.example.com": [_answers("1.1.1.1")],
            # socket.timeout has been an alias of TimeoutError since 3.10, so
            # the reported kind is the class's real name.
            "b.example.com": [socket.timeout("timed out")],
        },
        samples=3,
    )
    assert report["hosts"]["a.example.com"]["stable"] is True
    b = report["hosts"]["b.example.com"]
    assert b["failure_kinds"] == ["TimeoutError"]
    assert b["stable"] is False
    assert b["samples_resolved"] == 0


# ── The window it claims to have measured ───────────────────────────────────


def test_the_reported_window_is_the_window_it_waited(tool, monkeypatch):
    # A run sleeps BETWEEN samples, so n samples wait n-1 intervals. The report
    # states window_seconds; if the two disagree, every duration in the
    # docstring is off by one interval.
    report, slept = _run(
        tool,
        monkeypatch,
        ["a.example.com"],
        {"a.example.com": [_answers("1.1.1.1")]},
        samples=4,
        interval=10.0,
    )
    assert slept == [10.0, 10.0, 10.0], f"slept {slept}"
    assert report["samples"] == 4
    assert report["interval_seconds"] == 10.0
    assert sum(slept) == report["window_seconds"] - report["interval_seconds"], (
        "window_seconds claims more time than the run actually spent: "
        f"waited {sum(slept)}s, reported {report['window_seconds']}s"
    )


def test_a_single_sample_does_not_wait(tool, monkeypatch):
    _, slept = _run(
        tool,
        monkeypatch,
        ["a.example.com"],
        {"a.example.com": [_answers("1.1.1.1")]},
        samples=1,
        interval=30.0,
    )
    assert slept == [], "a one-sample run waited for a second sample it never took"


def test_every_host_is_sampled_every_round(tool, monkeypatch):
    # A per-host early exit would make the sample counts differ between hosts
    # while the report still claims one sample count for the whole run.
    hosts = ["a.example.com", "b.example.com", "c.example.com"]
    report, _ = _run(
        tool,
        monkeypatch,
        hosts,
        {h: [_answers("1.1.1.1")] for h in hosts},
        samples=3,
    )
    assert sorted(report["hosts"]) == sorted(hosts)
    for h in hosts:
        assert report["hosts"][h]["stable"] is True


# ── The list it ships with ──────────────────────────────────────────────────


def test_the_default_host_list_keeps_its_controls(tool):
    # The inference endpoints are the subject; github.com and pypi.org are the
    # control. Without a host known to drift, "everything is stable" cannot be
    # told apart from "the measurement is not working".
    assert {"github.com", "pypi.org"} <= set(tool.HOSTS)
    assert len(tool.HOSTS) > 2, "the controls are all that is left in the list"

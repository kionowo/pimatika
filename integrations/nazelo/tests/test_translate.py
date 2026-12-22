"""The join between a signed manifest and a kernel allow-list.

Every test here is about one of three properties, and they are the properties
that make the translation safe to attach to a sandbox:

1. **The kernel's view is a subset of the contract's.** A contract that cannot
   be compiled exactly is refused, never approximated — a wildcard host must not
   become "allow the parent domain".
2. **What the kernel cannot see is reported, not dropped.** Method, payload
   ceiling, purpose and data class stay in-process; a caller reading only the
   rules would otherwise believe the whole contract had been pushed down.
3. **Nothing is derived from an unverified manifest.** Programming a kernel
   filter from an unsigned YAML would hand the sandbox's shape to anyone who can
   edit the file.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib

import pytest

from pimatika_nazelo import (
    PermitNotVerified,
    Translation,
    permit_to_targets,
    permit_to_nazelo_rules,
    contracts_to_targets,
    describe,
    translation_to_nazelo_rules,
)

# The shape of a real permit, from examples/robotnav/sample-bundle/permit.yaml.
PERMIT_YAML = """
permit_version: '0.1'
intent_profile:
  usage_contracts:
  - allowed_methods: [POST]
    data_class: telemetry
    max_payload_kb: 64
    name: telemetry
    purpose: fleet_evidence
    target: https://telemetry.example.internal
  - allowed_methods: [POST]
    data_class: prompt
    max_payload_kb: 512
    name: inference
    purpose: model_call
    target: https://api.anthropic.com
runtime_capabilities:
  network_egress:
    default_policy: DENY
"""


# ---------------------------------------------------------------------------
# 1 — the kernel's view is a subset of the contract's
# ---------------------------------------------------------------------------


def test_https_target_compiles_to_host_and_default_port():
    t = contracts_to_targets([{"name": "a", "target": "https://api.example.com"}])
    assert len(t.targets) == 1
    target = t.targets[0]
    assert (target.host, target.port, target.transport) == (
        "api.example.com", 443, "tcp",
    )
    assert not target.is_literal_ip
    assert t.skipped == ()


def test_explicit_port_wins_over_the_scheme_default():
    t = contracts_to_targets([{"name": "a", "target": "https://host.internal:8443"}])
    assert t.targets[0].port == 8443


def test_http_defaults_to_80():
    t = contracts_to_targets([{"name": "a", "target": "http://host.internal"}])
    assert t.targets[0].port == 80


def test_a_bare_host_is_refused_as_the_contract_refuses_it():
    # pimatika_core::target::resolve rejects a target with no scheme; guessing
    # https here would compile what the signed contract can never contain.
    t = contracts_to_targets([{"name": "a", "target": "host.internal"}])
    assert t.targets == ()
    assert "no scheme" in t.skipped[0]


def test_ip_literal_is_marked_as_such():
    t = contracts_to_targets([{"name": "a", "target": "https://10.1.2.3:9000"}])
    assert t.targets[0].is_literal_ip
    assert t.targets[0].host == "10.1.2.3"


def test_wildcard_host_is_refused_not_widened():
    t = contracts_to_targets([{"name": "cdn", "target": "https://*.example.com"}])
    assert t.targets == ()
    assert len(t.skipped) == 1
    assert "wildcard" in t.skipped[0] and "cdn" in t.skipped[0]


def test_unknown_scheme_without_a_port_is_refused():
    t = contracts_to_targets([{"name": "weird", "target": "amqp://broker.internal"}])
    assert t.targets == ()
    assert "weird" in t.skipped[0]


def test_a_contract_without_a_target_is_refused():
    t = contracts_to_targets([{"name": "empty"}])
    assert t.targets == ()
    assert t.skipped == ("empty: no target",)


def test_one_bad_contract_does_not_discard_the_good_ones():
    t = contracts_to_targets([
        {"name": "ok", "target": "https://a.internal"},
        {"name": "bad", "target": "https://*.b.internal"},
    ])
    assert [x.contract_name for x in t.targets] == ["ok"]
    assert len(t.skipped) == 1


# ---------------------------------------------------------------------------
# 2 — the residue is reported
# ---------------------------------------------------------------------------


def test_residue_carries_what_the_kernel_cannot_see():
    t = permit_to_targets(PERMIT_YAML, verify=False)
    residue = {r.contract_name: r for r in t.residue}
    assert residue["telemetry"].allowed_methods == ("POST",)
    assert residue["telemetry"].max_payload_kb == 64
    assert residue["telemetry"].purpose == "fleet_evidence"
    assert residue["telemetry"].data_class == "telemetry"


def test_describe_names_both_layers_and_the_refusals():
    t = contracts_to_targets([
        {"name": "ok", "target": "https://a.internal", "allowed_methods": ["POST"],
         "max_payload_kb": 8, "purpose": "p", "data_class": "d"},
        {"name": "bad", "target": "https://*.b.internal"},
    ])
    text = describe(t)
    assert "kernel-enforced destinations:" in text
    assert "a.internal:443/tcp" in text
    assert "still enforced in-process by pimatika:" in text
    assert "methods POST" in text and "max 8 KB" in text
    assert "not compiled:" in text and "bad" in text


# ---------------------------------------------------------------------------
# 3 — nothing is derived from an unverified manifest
# ---------------------------------------------------------------------------


def test_verification_is_required_by_default(monkeypatch):
    # Simulate the binding being absent: the answer must be a refusal, never a
    # best-effort translation.
    import builtins

    real_import = builtins.__import__

    def _no_pimatika(name, *args, **kwargs):
        if name == "pimatika":
            raise ImportError("simulated: binding not built")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_pimatika)
    with pytest.raises(PermitNotVerified) as refused:
        permit_to_targets(PERMIT_YAML)
    # The way out it names is the one a user has: the binding is on PyPI. It
    # used to say "maturin build in pimatika/python", a source checkout's step.
    assert "pip install pimatika" in str(refused.value)
    assert "maturin" not in str(refused.value)


def test_a_permissive_default_policy_is_refused():
    permissive = PERMIT_YAML.replace("default_policy: DENY", "default_policy: ALLOW")
    with pytest.raises(ValueError, match="default_policy"):
        permit_to_targets(permissive, verify=False)


def test_a_missing_default_policy_is_refused():
    without = PERMIT_YAML.split("runtime_capabilities:")[0]
    with pytest.raises(ValueError, match="default_policy"):
        permit_to_targets(without, verify=False)


# ---------------------------------------------------------------------------
# The naZelo mapping itself
# ---------------------------------------------------------------------------


def test_targets_become_nazelo_rules():
    pytest.importorskip("nazelo")
    from nazelo.network_rules import RuleAction, RuleTarget

    t = permit_to_targets(PERMIT_YAML, verify=False)
    rules = translation_to_nazelo_rules(t)

    assert len(rules) == 2
    by_value = {r.value: r for r in rules}
    assert by_value["telemetry.example.internal"].ports == (443,)
    assert by_value["telemetry.example.internal"].action is RuleAction.ALLOW
    assert by_value["telemetry.example.internal"].target is RuleTarget.DOMAIN
    assert by_value["api.anthropic.com"].transport == "tcp"


def test_an_ip_literal_becomes_a_cidr_rule():
    pytest.importorskip("nazelo")
    from nazelo.network_rules import RuleTarget

    t = contracts_to_targets([{"name": "a", "target": "https://10.1.2.3:9000"}])
    rules = translation_to_nazelo_rules(t)
    assert rules[0].target is RuleTarget.CIDR
    assert rules[0].value == "10.1.2.3/32"
    assert rules[0].ports == (9000,)


def test_an_empty_translation_is_refused_rather_than_attached():
    # naZelo reads an empty clause list as deny-all. A workload whose contracts
    # merely failed to parse must not be silently cut off from the network it
    # was authorised to reach.
    empty = contracts_to_targets([{"name": "bad", "target": "https://*.x.internal"}])
    assert isinstance(empty, Translation) and not empty.enforceable
    with pytest.raises(ValueError, match="no target compiled"):
        translation_to_nazelo_rules(empty)


def test_the_rules_resolve_against_real_dns():
    # The half of the property the measurement in tools/ is about: naZelo resolves
    # at attach time and fails closed, so a rule that resolves to nothing yields
    # no clause at all.
    pytest.importorskip("nazelo")
    from nazelo.network_rules import resolve_rules

    t = contracts_to_targets([{"name": "a", "target": "https://api.anthropic.com"}])
    clauses = resolve_rules(translation_to_nazelo_rules(t))
    assert len(clauses) == 1
    assert clauses[0].ports == (443,)
    assert clauses[0].cidrs, "expected at least one resolved address"


# ---------------------------------------------------------------------------
# The seam itself, against a really signed manifest
# ---------------------------------------------------------------------------

TEST_KEY_HEX = "ab" * 32  # the key tests/fixtures/signed_permit.yaml was signed with
FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "signed_permit.yaml"


@pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in ../../python)",
)
def test_a_signed_permit_compiles_and_a_tampered_one_does_not():
    """The property the whole package rests on, demonstrated rather than asserted.

    The fixture was produced by the real `pimatika-cli sign-permit`. Changing the
    single host in it — the exact edit an attacker would make to widen the
    sandbox — must not yield a rule.
    """
    signed = FIXTURE.read_text(encoding="utf-8")

    translation = permit_to_targets(signed, signing_key_hex=TEST_KEY_HEX)
    assert [t.host for t in translation.targets] == ["api.anthropic.com"]
    assert translation.targets[0].port == 443
    assert translation.residue[0].allowed_methods == ("POST",)

    tampered = signed.replace("api.anthropic.com", "api.evil.example")
    with pytest.raises(ValueError, match="signature invalid"):
        permit_to_targets(tampered, signing_key_hex=TEST_KEY_HEX)


# ---------------------------------------------------------------------------
# The host is the engine's, or it is refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["faß.invalid", "bücher.example", "ex%61mple.com",
                                  "2130706433", "127.1", "0x7f.1"])
def test_a_host_only_the_engine_can_read_does_not_compile_without_it(host):
    # `faß.invalid` is xn--fa-hia.invalid to the engine and fass.invalid to
    # Python's IDNA codec: passed on as written, the filter opens another domain.
    t = contracts_to_targets([{"name": "c", "target": f"https://{host}"}])
    assert t.targets == ()
    assert "in-process" in t.skipped[0]


def test_the_rule_carries_the_host_the_engine_resolved():
    t = contracts_to_targets([{"name": "c", "target": "https://faß.invalid"}],
                             resolve_host=lambda raw: "xn--fa-hia.invalid")
    assert [x.host for x in t.targets] == ["xn--fa-hia.invalid"]


def test_a_target_the_engine_refuses_compiles_to_nothing():
    def refuse(raw):
        raise ValueError("refused by the engine")

    t = contracts_to_targets([{"name": "c", "target": "https://h.example"}], resolve_host=refuse)
    assert t.targets == ()
    assert "refused by the engine" in t.skipped[0]


def test_a_plain_host_and_a_literal_address_still_compile():
    t = contracts_to_targets([
        {"name": "a", "target": "https://Api.Example.com"},
        {"name": "b", "target": "https://[2001:db8::1]:8443"},
        {"name": "c", "target": "modbus://10.0.0.1"},
    ])
    assert t.skipped == ()
    assert [x.host for x in t.targets] == ["api.example.com", "2001:db8::1", "10.0.0.1"]


@pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in ../../python)",
)
def test_the_real_engine_decides_the_host():
    from pimatika import resolve_target_host

    t = contracts_to_targets(
        [
            {"name": "web", "target": "https://faß.invalid"},
            # A non-special scheme keeps its host opaque: no IDNA, percent-encoded.
            {"name": "ot", "target": "modbus://faß.invalid"},
        ],
        resolve_host=resolve_target_host,
    )
    assert [(x.contract_name, x.host) for x in t.targets] == [("web", "xn--fa-hia.invalid")]
    assert len(t.skipped) == 1 and t.skipped[0].startswith("ot:")


# ---------------------------------------------------------------------------
# The operator-facing command
# ---------------------------------------------------------------------------


def _write_permit(tmp_path, target: str) -> pathlib.Path:
    p = tmp_path / "permit.yaml"
    p.write_text(
        "permit_version: '0.1'\n"
        "intent_profile:\n"
        "  usage_contracts:\n"
        "  - name: c\n"
        f"    target: {target}\n"
        "    allowed_methods: [POST]\n"
        "runtime_capabilities:\n"
        "  network_egress:\n"
        "    default_policy: DENY\n"
    , encoding="utf-8")
    return p


def test_plan_refuses_a_line_for_an_https_only_contract(tmp_path, capsys):
    """`--allow host` grants 80 and 443 over TCP and UDP. An HTTPS contract
    signed 443/TCP: the line used to be printed, granting three more."""
    from pimatika_nazelo.__main__ import main

    rc = main([str(_write_permit(tmp_path, "https://api.example.com")), "--no-verify"])
    out = capsys.readouterr()
    assert rc == 1
    assert "nazelo run" not in out.out
    assert "api.example.com:80/tcp" in out.err
    assert "api.example.com:443/udp" in out.err
    # The way out it names is the launcher, which keeps port and transport.
    assert "python -m pimatika_nazelo.sandbox" in out.err
    assert "--no-verify" in out.err  # the warning, not the flag being echoed


def test_plan_refuses_to_write_a_lossy_line(tmp_path, capsys):
    """`--allow host` grants 80,443 — wrong in both directions for :8443."""
    from pimatika_nazelo.__main__ import main

    rc = main([str(_write_permit(tmp_path, "https://api.example.com:8443")), "--no-verify"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "8443" in err and "pimatika_nazelo.sandbox" in err
    assert "would NOT grant: api.example.com:8443/tcp" in err


def test_plan_refuses_an_empty_allow_list(tmp_path, capsys):
    from pimatika_nazelo.__main__ import main

    rc = main([str(_write_permit(tmp_path, "https://*.example.com")), "--no-verify"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "deny-all" in err


# ---------------------------------------------------------------------------
# The printed line, compared rule by rule with what the manifest grants
# ---------------------------------------------------------------------------


def _translation(*targets: str) -> Translation:
    return contracts_to_targets(
        [{"name": f"c{i}", "target": t} for i, t in enumerate(targets)]
    )


@pytest.mark.parametrize(
    "targets",
    [
        ("https://api.example.com",),                       # HTTPS only
        ("http://api.example.com",),                        # HTTP only
        ("https://a.example.com", "https://b.example.com"),  # several hosts
        ("https://a.example.com", "http://a.example.com"),   # both web ports
    ],
    ids=["https-only", "http-only", "multiple-hosts", "both-ports-one-host"],
)
def test_no_line_is_printed_whose_rules_differ_from_the_manifest(targets):
    from pimatika_nazelo.__main__ import (
        _nazelo_run_line,
        effective_cli_rules,
        manifest_rules,
    )

    t = _translation(*targets)
    hosts = sorted({x.host for x in t.targets})
    granted, signed = effective_cli_rules(hosts), manifest_rules(t)
    assert granted != signed, "--allow grants UDP and both web ports; no manifest here does"
    assert signed < granted, "the line would only ever widen these manifests"
    line, refusal = _nazelo_run_line(t, "w")
    assert line is None and refusal


def test_a_line_is_printed_only_when_the_rules_match_exactly():
    """The gate itself: when the signed rules ARE what `--allow` programs
    (80 and 443, TCP and UDP), the line is faithful and is printed."""
    from pimatika_nazelo import EgressTarget
    from pimatika_nazelo.__main__ import _nazelo_run_line

    exact = Translation(
        targets=(
            EgressTarget("c", "a.example.com", 80, "tcp"),
            EgressTarget("c", "a.example.com", 80, "udp"),
            EgressTarget("c", "a.example.com", 443, "tcp"),
            EgressTarget("c", "a.example.com", 443, "udp"),
        )
    )
    line, refusal = _nazelo_run_line(exact, "w")
    assert refusal is None
    assert line == 'nazelo run "w" --trust-level 2 -c exec -c egress --allow a.example.com'

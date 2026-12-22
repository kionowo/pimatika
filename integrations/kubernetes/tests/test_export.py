"""A signed manifest's destinations, written as a cluster egress policy.

The properties, one per section:

1. **Every destination the translator compiles is in the Cilium policy, with its
   port and transport, and nothing else is.** DNS is opened for the manifest's
   names only.
2. **A NetworkPolicy is written only when it can be faithful.** It knows
   addresses, so a hostname makes the export refuse rather than leave the
   destination out or open the world for it.
3. **Nothing is written from nothing.** An empty egress policy is a deny-all.
4. **Nothing is derived from an unverified manifest**, as in the naZelo
   projection whose verification this reuses.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib

import pytest
import yaml

from pimatika_kubernetes import permit_to_policies, translation_to_policies
from pimatika_kubernetes.__main__ import main
from pimatika_nazelo import PermitNotVerified, contracts_to_targets

SELECTOR = {"app": "infer"}


def _export(contracts, **kw):
    return translation_to_policies(
        contracts_to_targets(contracts), name="pimatika-egress",
        namespace="inference", pod_selector=SELECTOR, **kw)


def _permit(contracts) -> str:
    return yaml.safe_dump({
        "policy_identity": {"permit_digest": "blake3:" + "ab" * 32},
        "intent_profile": {"usage_contracts": contracts},
        "runtime_capabilities": {"network_egress": {"default_policy": "DENY"}},
    })


# ---------------------------------------------------------------------------
# 1 — Cilium: every compiled destination, and only those
# ---------------------------------------------------------------------------


def test_a_hostname_becomes_an_fqdn_rule_on_its_signed_port():
    e = _export([{"name": "inference", "target": "https://api.anthropic.com"}])
    spec = e.cilium["spec"]
    assert spec["endpointSelector"] == {"matchLabels": SELECTOR}
    fqdn = [r for r in spec["egress"] if "toFQDNs" in r]
    assert fqdn == [{
        "toFQDNs": [{"matchName": "api.anthropic.com"}],
        "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
    }]


def test_dns_is_opened_for_the_manifest_names_only():
    e = _export([
        {"name": "a", "target": "https://api.anthropic.com"},
        {"name": "b", "target": "mqtts://broker.plant.internal"},
    ])
    dns = [r for r in e.cilium["spec"]["egress"] if "toEndpoints" in r]
    assert len(dns) == 1
    assert dns[0]["toEndpoints"] == [{"matchLabels": {
        "k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns"}}]
    assert dns[0]["toPorts"][0]["rules"]["dns"] == [
        {"matchName": "api.anthropic.com"}, {"matchName": "broker.plant.internal"}]


def test_a_cluster_resolver_with_other_labels_is_named_by_the_caller():
    e = _export([{"name": "a", "target": "https://api.anthropic.com"}],
                dns_selector={"k8s:app": "unbound"})
    dns = [r for r in e.cilium["spec"]["egress"] if "toEndpoints" in r]
    assert dns[0]["toEndpoints"] == [{"matchLabels": {"k8s:app": "unbound"}}]


def test_udp_protocols_keep_their_transport():
    e = _export([{"name": "sensor", "target": "coap://10.0.0.7"}])
    rules = e.cilium["spec"]["egress"]
    assert rules == [{
        "toCIDR": ["10.0.0.7/32"],
        "toPorts": [{"ports": [{"port": "5683", "protocol": "UDP"}]}],
    }]


def test_literal_addresses_need_no_dns():
    e = _export([{"name": "plc", "target": "modbus://192.168.1.20"},
                 {"name": "v6", "target": "https://[2001:db8::1]"}])
    rules = e.cilium["spec"]["egress"]
    assert not any("toEndpoints" in r for r in rules)
    assert [r["toCIDR"] for r in rules] == [["192.168.1.20/32"], ["2001:db8::1/128"]]


def test_the_permit_digest_travels_as_an_annotation():
    e = translation_to_policies(
        contracts_to_targets([{"name": "a", "target": "https://h.example"}]),
        name="p", namespace="ns", pod_selector=SELECTOR, permit_digest="blake3:" + "cd" * 32)
    assert e.cilium["metadata"]["annotations"] == {
        "pimatika.dev/permit-digest": "blake3:" + "cd" * 32}


def test_a_wildcard_is_left_out_with_its_reason_not_widened():
    e = _export([{"name": "ok", "target": "https://api.anthropic.com"},
                 {"name": "wide", "target": "https://*.example.com"}])
    hosts = [r["toFQDNs"][0]["matchName"] for r in e.cilium["spec"]["egress"] if "toFQDNs" in r]
    assert hosts == ["api.anthropic.com"]
    assert any(i.reason == "contract_not_compiled" and i.contract_name == "wide"
               for i in e.left_out)


def test_the_residue_stays_reported():
    e = _export([{"name": "a", "target": "https://h.example", "allowed_methods": ["POST"],
                  "max_payload_kb": 64, "purpose": "p", "data_class": "telemetry"}])
    assert e.translation.residue[0].allowed_methods == ("POST",)


# ---------------------------------------------------------------------------
# 2 — NetworkPolicy: only when faithful
# ---------------------------------------------------------------------------


def test_addresses_only_give_a_networkpolicy():
    e = _export([{"name": "plc", "target": "modbus://192.168.1.20"},
                 {"name": "sensor", "target": "coap://10.0.0.7"}])
    k = e.kubernetes
    assert k["apiVersion"] == "networking.k8s.io/v1"
    assert k["spec"]["podSelector"] == {"matchLabels": SELECTOR}
    assert k["spec"]["policyTypes"] == ["Egress"]
    assert k["spec"]["egress"] == [
        {"to": [{"ipBlock": {"cidr": "192.168.1.20/32"}}],
         "ports": [{"port": 502, "protocol": "TCP"}]},
        {"to": [{"ipBlock": {"cidr": "10.0.0.7/32"}}],
         "ports": [{"port": 5683, "protocol": "UDP"}]},
    ]
    assert e.left_out == ()


def test_a_hostname_refuses_the_networkpolicy_and_says_why():
    e = _export([{"name": "plc", "target": "modbus://192.168.1.20"},
                 {"name": "inference", "target": "https://api.anthropic.com"}])
    assert e.kubernetes is None
    assert e.cilium is not None
    [item] = e.left_out
    assert item.reason == "hostname_needs_fqdn_policy"
    assert item.contract_name == "inference"


# ---------------------------------------------------------------------------
# 3 — nothing from nothing
# ---------------------------------------------------------------------------


def test_nothing_compiled_writes_no_policy():
    e = _export([{"name": "wide", "target": "https://*.example.com"}])
    assert e.cilium is None and e.kubernetes is None
    assert [i.reason for i in e.left_out] == ["contract_not_compiled", "no_target_compiled"]


def test_an_empty_selector_is_refused():
    with pytest.raises(ValueError, match="every pod"):
        translation_to_policies(
            contracts_to_targets([{"name": "a", "target": "https://h.example"}]),
            name="p", namespace="ns", pod_selector={})


def test_a_name_kubernetes_would_reject_is_refused_here():
    with pytest.raises(ValueError, match="not a valid Kubernetes name"):
        translation_to_policies(
            contracts_to_targets([{"name": "a", "target": "https://h.example"}]),
            name="Pimatika_Egress", namespace="ns", pod_selector=SELECTOR)


def test_a_permissive_manifest_is_refused():
    doc = yaml.safe_load(_permit([{"name": "a", "target": "https://h.example"}]))
    doc["runtime_capabilities"]["network_egress"]["default_policy"] = "ALLOW"
    with pytest.raises(ValueError, match="DENY"):
        permit_to_policies(yaml.safe_dump(doc), namespace="ns", pod_selector=SELECTOR,
                        verify=False)


# ---------------------------------------------------------------------------
# 4 — verified first
# ---------------------------------------------------------------------------

TEST_KEY_HEX = "ab" * 32  # the key the naZelo projection's fixture was signed with
FIXTURE = (pathlib.Path(__file__).resolve().parents[2]
           / "nazelo" / "tests" / "fixtures" / "signed_permit.yaml")


@pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in ../../python)",
)
def test_a_signed_permit_exports_and_a_tampered_one_does_not():
    signed = FIXTURE.read_text(encoding="utf-8")
    e = permit_to_policies(signed, namespace="ns", pod_selector=SELECTOR,
                        signing_key_hex=TEST_KEY_HEX)
    assert [r["toFQDNs"][0]["matchName"] for r in e.cilium["spec"]["egress"]
            if "toFQDNs" in r] == ["api.anthropic.com"]
    assert e.cilium["metadata"]["annotations"]["pimatika.dev/permit-digest"].startswith("blake3:3a67")

    tampered = signed.replace("https://api.anthropic.com", "https://attacker.example")
    with pytest.raises(Exception):
        permit_to_policies(tampered, namespace="ns", pod_selector=SELECTOR,
                        signing_key_hex=TEST_KEY_HEX)


def test_without_the_binding_nothing_is_written(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_pimatika(name, *a, **kw):
        if name == "pimatika":
            raise ImportError("not here")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_pimatika)
    with pytest.raises(PermitNotVerified):
        permit_to_policies(_permit([{"name": "a", "target": "https://h.example"}]),
                        namespace="ns", pod_selector=SELECTOR)


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------


def _cli(tmp_path, contracts, *extra):
    path = tmp_path / "permit.yaml"
    path.write_text(_permit(contracts), encoding="utf-8")
    import pimatika_kubernetes.export as ex
    original = ex.permit_to_targets
    ex.permit_to_targets = lambda y, **kw: original(y, verify=False)
    try:
        return main([str(path), "-n", "inference", "-l", "app=infer", *extra])
    finally:
        ex.permit_to_targets = original


def test_cli_prints_a_cilium_policy(tmp_path, capsys):
    assert _cli(tmp_path, [{"name": "a", "target": "https://api.anthropic.com"}]) == 0
    out = yaml.safe_load(capsys.readouterr().out)
    assert out["kind"] == "CiliumNetworkPolicy"
    assert out["metadata"]["namespace"] == "inference"


def test_cli_does_not_call_a_name_in_the_cilium_policy_left_out(tmp_path, capsys):
    # The Cilium policy holds the name as an FQDN rule. `left out
    # [hostname_needs_fqdn_policy]` is about the NetworkPolicy, which was not
    # asked for; printed here, it said the destination was missing.
    assert _cli(tmp_path, [{"name": "a", "target": "https://api.anthropic.com"}]) == 0
    captured = capsys.readouterr()
    assert "api.anthropic.com" in str(yaml.safe_load(captured.out)["spec"]["egress"])
    assert "hostname_needs_fqdn_policy" not in captured.err
    assert "left out" not in captured.err


def test_cli_still_reports_what_the_cilium_policy_lacks(tmp_path, capsys):
    assert _cli(tmp_path, [{"name": "a", "target": "https://api.anthropic.com"},
                           {"name": "wide", "target": "https://*.example.com"}]) == 0
    assert "left out [contract_not_compiled]" in capsys.readouterr().err


def test_cli_refuses_a_networkpolicy_it_cannot_write(tmp_path, capsys):
    code = _cli(tmp_path, [{"name": "a", "target": "https://api.anthropic.com"}],
                "--format", "kubernetes")
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "hostname_needs_fqdn_policy" in captured.err


def test_cli_refuses_an_unverifiable_permit(tmp_path, capsys):
    path = tmp_path / "permit.yaml"
    path.write_text(_permit([{"name": "a", "target": "https://h.example"}]), encoding="utf-8")
    code = main([str(path), "-n", "ns", "-l", "app=x", "--signing-key-hex", "00" * 32])
    assert code == 2
    assert "refused" in capsys.readouterr().err

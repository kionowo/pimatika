"""Compile a verified permit into the egress policies a Kubernetes cluster enforces.

The naZelo projection pushes a permit's destinations into a sandbox's eBPF filter.
A workload that runs as a pod has no naZelo sandbox around it: its node's
network plugin is what drops or forwards its packets. This module writes the
same destinations in the two forms such a plugin reads.

* **CiliumNetworkPolicy** (``cilium.io/v2``) carries a hostname as ``toFQDNs``,
  so every contract the translator compiles fits. Cilium learns a name's
  addresses by watching the pod's DNS answers, which needs a DNS rule: the
  policy allows queries to the cluster resolver **for the manifest's names
  only**. A resolver is egress like any other, and opening it wide would reopen
  the tunnelling channel the policy exists to close.
* **NetworkPolicy** (``networking.k8s.io/v1``) knows addresses and ports and
  nothing else. It is written only when every destination is a literal IP: a
  policy that left a hostname out would cut the pod off from a destination the
  permit allows, and a policy that opened ``0.0.0.0/0`` for it would allow
  everything. Neither is the signed intent, so the export refuses and says why.

Either policy is a deny-by-default on egress for the pods it selects: Kubernetes
and Cilium both drop egress a selected pod's policies do not name.

WHAT IT DOES NOT CLAIM. Like the kernel filter, these policies see where a pod
connects. The method, payload ceiling, purpose and data class stay enforced
in-process by Pimatika, and the export reports them as *residue*.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from pimatika_nazelo import Translation, permit_to_targets

__all__ = [
    "DEFAULT_DNS_SELECTOR",
    "Export",
    "LeftOut",
    "permit_to_policies",
    "translation_to_policies",
]

#: The pods of the cluster resolver on a stock cluster (CoreDNS keeps the
#: ``k8s-app: kube-dns`` label). A cluster with another resolver passes its own.
DEFAULT_DNS_SELECTOR: dict[str, str] = {
    "k8s:io.kubernetes.pod.namespace": "kube-system",
    "k8s:k8s-app": "kube-dns",
}

_PROTOCOLS = {"tcp": "TCP", "udp": "UDP"}
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class LeftOut:
    """A destination, or a whole policy, the export did not write — and why.

    ``reason`` is a stable code a caller may branch on; ``message`` is prose and
    may be reworded.
    """

    reason: str
    message: str
    contract_name: str | None = None


@dataclass(frozen=True)
class Export:
    """The two policies, the translation they came from, and what was left out.

    ``kubernetes`` is ``None`` when a faithful NetworkPolicy cannot be written;
    ``left_out`` then says which contracts prevented it.
    """

    translation: Translation
    cilium: dict[str, Any] | None
    kubernetes: dict[str, Any] | None
    left_out: tuple[LeftOut, ...] = field(default_factory=tuple)


def _metadata(name: str, namespace: str, permit_digest: str | None) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "name": name,
        "namespace": namespace,
        "labels": {"app.kubernetes.io/managed-by": "pimatika"},
    }
    if permit_digest:
        # An annotation, not a label: a label value is limited to 63 characters
        # and `blake3:` plus 64 hex digits is 71.
        meta["annotations"] = {"pimatika.dev/permit-digest": permit_digest}
    return meta


def _ports(port: int, transport: str) -> list[dict[str, str]]:
    return [{"port": str(port), "protocol": _PROTOCOLS[transport]}]


def _cidr(host: str) -> str:
    return f"{host}/128" if ":" in host else f"{host}/32"


def _cilium(translation: Translation, meta: dict[str, Any],
            pod_selector: Mapping[str, str],
            dns_selector: Mapping[str, str]) -> dict[str, Any]:
    egress: list[dict[str, Any]] = []
    names = sorted({t.host for t in translation.targets if not t.is_literal_ip})
    if names:
        egress.append({
            "toEndpoints": [{"matchLabels": dict(dns_selector)}],
            "toPorts": [{
                "ports": [{"port": "53", "protocol": "ANY"}],
                "rules": {"dns": [{"matchName": n} for n in names]},
            }],
        })
    for t in translation.targets:
        rule: dict[str, Any] = (
            {"toCIDR": [_cidr(t.host)]} if t.is_literal_ip
            else {"toFQDNs": [{"matchName": t.host}]}
        )
        rule["toPorts"] = [{"ports": _ports(t.port, t.transport)}]
        egress.append(rule)
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": meta,
        "spec": {
            "endpointSelector": {"matchLabels": dict(pod_selector)},
            "egress": egress,
        },
    }


def _kubernetes(translation: Translation, meta: dict[str, Any],
                pod_selector: Mapping[str, str]) -> dict[str, Any]:
    egress = [
        {
            "to": [{"ipBlock": {"cidr": _cidr(t.host)}}],
            "ports": [{"port": t.port, "protocol": _PROTOCOLS[t.transport]}],
        }
        for t in translation.targets
    ]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": meta,
        "spec": {
            "podSelector": {"matchLabels": dict(pod_selector)},
            "policyTypes": ["Egress"],
            "egress": egress,
        },
    }


def translation_to_policies(
    translation: Translation,
    *,
    name: str,
    namespace: str,
    pod_selector: Mapping[str, str],
    permit_digest: str | None = None,
    dns_selector: Mapping[str, str] = DEFAULT_DNS_SELECTOR,
) -> Export:
    """Write the policies for an already-compiled translation.

    Refuses an empty pod selector: in both APIs it selects every pod in the
    namespace, which would put the whole namespace under one workload's
    manifest.
    """
    if not _NAME.match(name):
        raise ValueError(
            f"policy name {name!r} is not a valid Kubernetes name "
            f"(lowercase letters, digits and '-', at most 63 characters)")
    if not pod_selector:
        raise ValueError(
            "an empty pod selector selects every pod in the namespace; name the "
            "workload's labels")

    left_out = [
        LeftOut("contract_not_compiled", s, s.split(":", 1)[0])
        for s in translation.skipped
    ]
    if not translation.enforceable:
        # An egress policy with no rule drops everything. That is the right
        # default for a pod nobody described and the wrong outcome for a
        # workload whose contracts merely failed to compile.
        left_out.append(LeftOut(
            "no_target_compiled",
            "no contract compiled to a destination, so no policy is written: an "
            "empty egress policy would cut the pod off entirely"))
        return Export(translation, None, None, tuple(left_out))

    meta = _metadata(name, namespace, permit_digest)
    cilium = _cilium(translation, meta, pod_selector, dns_selector)

    by_name = [t for t in translation.targets if not t.is_literal_ip]
    kubernetes = None
    if by_name:
        for t in by_name:
            left_out.append(LeftOut(
                "hostname_needs_fqdn_policy",
                f"{t.contract_name}: {t.host} is a name, and a NetworkPolicy only "
                f"knows addresses; no NetworkPolicy is written, use the "
                f"CiliumNetworkPolicy",
                t.contract_name))
    else:
        kubernetes = _kubernetes(translation, _metadata(name, namespace, permit_digest),
                                 pod_selector)
    return Export(translation, cilium, kubernetes, tuple(left_out))


def _permit_digest(permit_yaml: str) -> str | None:
    import yaml

    doc = yaml.safe_load(permit_yaml) or {}
    identity = doc.get("policy_identity") if isinstance(doc, dict) else None
    digest = identity.get("permit_digest") if isinstance(identity, dict) else None
    return str(digest) if digest else None


def permit_to_policies(
    permit_yaml: str,
    *,
    namespace: str,
    pod_selector: Mapping[str, str],
    name: str = "pimatika-egress",
    dns_selector: Mapping[str, str] = DEFAULT_DNS_SELECTOR,
    verify: bool = True,
    signing_key_hex: str | None = None,
) -> Export:
    """Verify a permit, then write its egress policies.

    Verification is the naZelo projection's: the ``pimatika`` binding checks the
    signature, refuses a draft and requires ``default_policy: DENY`` before a
    single contract is read. A cluster policy written from an unverified file
    would let anyone who can edit it widen what the pod may reach.
    """
    translation = permit_to_targets(
        permit_yaml, verify=verify, signing_key_hex=signing_key_hex)
    return translation_to_policies(
        translation, name=name, namespace=namespace, pod_selector=pod_selector,
        permit_digest=_permit_digest(permit_yaml), dns_selector=dns_selector)

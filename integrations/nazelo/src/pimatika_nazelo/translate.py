"""Compile a permit's usage contracts into a kernel-level egress allow-list.

Pimatika v1 is a cooperative control: a process that does not call the enforcer
still reaches the network. naZelo already owns the other half — ``resolve_rules``
takes a hostname, resolves it at attach time and fails closed, and
``EbpfEgressController`` programs the result as a per-sandbox allow-list where
anything unmatched is dropped. Nothing joined the two: no file in naZelo mentions
a permit.

This is the join, and it is deliberately a **pure function** over the contracts:
its result is inspectable and testable without a kernel, a sandbox or a network.

WHAT IT DOES NOT CLAIM. A kernel-level allow-list sees addresses and ports. It
does not see the HTTP method, the payload size, the declared purpose or the data
class — under TLS it does not even see the path. Those four remain enforced
in-process by Pimatika, and this module reports them as *residue* rather than
dropping them silently, because a reader who sees only the allow-list would
otherwise conclude the whole contract had been pushed into the kernel.

So the two layers compose and neither subsumes the other:

    kernel   — where a workload may connect at all      (closes the bypass)
    process  — why, with which method, how much data    (the contract)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

__all__ = [
    "UnsupportedTranslation",
    "EgressTarget",
    "Residue",
    "Translation",
    "contracts_to_targets",
    "translation_to_nazelo_rules",
]

# Every scheme the Rust contract model (pimatika_core::target) knows, with the
# port it defaults to and the transport the protocol actually runs over. The
# ports must agree with `default_port_for` exactly — tests/test_parity.py reads
# the shared fixture both sides are checked against. The transport is what the
# kernel needs and the Rust side does not: CoAP and BACnet/IP are UDP, and a
# TCP rule for them would let nothing through, while a rule for "any" would
# open the other transport too.
_SCHEMES: dict[str, tuple[int, str]] = {
    "http": (80, "tcp"),
    "https": (443, "tcp"),
    "grpc": (443, "tcp"),
    "modbus": (502, "tcp"),
    "s7": (102, "tcp"),
    "mqtt": (1883, "tcp"),
    "mqtts": (8883, "tcp"),
    "opc.tcp": (4840, "tcp"),
    "coap": (5683, "udp"),
    "coaps": (5684, "udp"),
    "dnp3": (20000, "tcp"),
    "bacnet": (47808, "udp"),
    "enip": (44818, "tcp"),  # EtherNet/IP; "ethernet_ip" has an underscore,
    # which is not a valid URL scheme, so a target names it "enip".
    "slmp": (5007, "tcp"),   # Mitsubishi MELSEC; 5007 is the common value, overridable
    "fins": (9600, "tcp"),   # Omron FINS/TCP
    "ads": (48898, "tcp"),   # Beckhoff ADS/AMS
}


# A name the engine and a resolver cannot read differently: lowercase ASCII,
# nothing for an IDNA codec or a percent-decoder to rewrite.
_PLAIN_HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?")


class UnsupportedTranslation(ValueError):
    """A target the contract model accepts and a kernel rule cannot express
    faithfully — reported as such, never approximated."""


@dataclass(frozen=True)
class EgressTarget:
    """One destination the kernel may allow: a host and a port, nothing more."""

    contract_name: str
    host: str
    port: int
    transport: str = "tcp"
    is_literal_ip: bool = False


@dataclass(frozen=True)
class Residue:
    """The part of a contract a kernel allow-list cannot enforce.

    Kept per contract rather than aggregated: "POST only, 64 KB" means something
    attached to a target and nothing at all on its own.
    """

    contract_name: str
    allowed_methods: tuple[str, ...] = ()
    max_payload_kb: int | None = None
    purpose: str | None = None
    data_class: str | None = None


@dataclass(frozen=True)
class Translation:
    """What the kernel will enforce, what stays in-process, what was refused."""

    targets: tuple[EgressTarget, ...] = ()
    residue: tuple[Residue, ...] = ()
    skipped: tuple[str, ...] = ()

    @property
    def enforceable(self) -> bool:
        """True when at least one target compiled.

        A translation with no targets and a non-empty ``skipped`` must never be
        attached: an empty allow-list is a *deny-all* in naZelo
        (``allow_all_when_empty=False``), so a workload whose contracts all
        failed to compile would be silently cut off from the network it was
        authorised to reach.
        """
        return bool(self.targets)


def _split_target(raw: str) -> tuple[str, int, str]:
    """``scheme://host[:port]`` → ``(host, port, transport)``.

    Accepts what ``pimatika_core::target::resolve`` accepts and refuses what it
    refuses — a scheme is required; credentials, a query or a fragment are not
    allowed; only gRPC carries a path, of exactly one segment; a scheme with no
    known default needs an explicit port. ``ValueError`` for a target the
    contract model itself rejects; :class:`UnsupportedTranslation` for one it
    accepts but a kernel rule cannot carry (a bespoke scheme on an explicit
    port: its transport is unknown, so neither TCP nor UDP would be faithful).
    """
    text = raw.strip()
    if "://" not in text:
        raise ValueError(f"target {raw!r} has no scheme")
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if parts.username is not None or parts.password is not None:
        raise ValueError("userinfo (credentials) not allowed in a target")
    if parts.query or parts.fragment:
        raise ValueError(f"target {raw!r} carries a query or fragment")
    host = parts.hostname
    if not host:
        raise ValueError(f"no host in target {raw!r}")
    path = parts.path
    if scheme == "grpc":
        method = path[1:] if path.startswith("/") else path
        if not method or "/" in method:
            raise ValueError(f"grpc target {raw!r} must name exactly one /Method")
    elif path not in ("", "/"):
        raise ValueError(f"{scheme} target {raw!r} must not include a path")
    known = _SCHEMES.get(scheme)
    port = parts.port
    if port is None:
        if known is None:
            raise ValueError(
                f"target {raw!r} has scheme {scheme!r} with no default port; "
                f"give it an explicit port"
            )
        port = known[0]
    if known is None:
        raise UnsupportedTranslation(
            f"scheme {scheme!r} on port {port} is accepted by the contract, but its "
            f"transport (TCP or UDP) is unknown, so no kernel rule can carry it "
            f"faithfully; the contract stays enforced in-process only"
        )
    return host, port, known[1]


def _kernel_host(raw: str, host: str, resolve_host: Callable[[str], str] | None) -> str:
    """The host a kernel rule may carry for ``raw``: the one the engine decided.

    The judge recognises the destination ``pimatika_core::target::resolve``
    returns, and that is the name that must reach the allow-list. ``faß.invalid``
    resolves there to ``xn--fa-hia.invalid``; handed over as written, Python's
    IDNA codec turns it into ``fass.invalid``, another domain, whose addresses
    the filter would then open.

    ``resolve_host`` is the engine's answer. Without it, only a name no later
    layer can rewrite goes through. What remains after the engine and still is
    not plain — a non-special scheme keeps its host opaque, percent-encoded —
    is refused too: a resolver would look up something else.
    """
    if resolve_host is not None:
        host = resolve_host(raw.strip())
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    last_label = host.rstrip(".").rsplit(".", 1)[-1]
    # A name ending in a number is an IPv4 address in another spelling.
    if (
        not _PLAIN_HOST.fullmatch(host)
        or last_label.isdigit()
        or last_label.startswith("0x")
    ):
        raise UnsupportedTranslation(
            f"host {host!r} has no form the engine and a resolver are sure to read "
            f"alike; the contract stays enforced in-process only"
        )
    return host


def contracts_to_targets(
    contracts: Sequence[Mapping[str, Any]],
    *,
    resolve_host: Callable[[str], str] | None = None,
) -> Translation:
    """Compile ``intent_profile.usage_contracts`` into destinations + residue.

    A contract that cannot be compiled is **skipped with a reason**, never
    approximated. The two cases that matter:

    * A wildcard host (``*.example.com``). naZelo resolves an exact name to
      addresses at attach time; a wildcard has no addresses to resolve, and the
      permissive reading — allow the parent domain — would widen the allow-list
      beyond the signed intent. Refusing keeps the kernel's view a subset of the
      contract's.
    * A target with no host, or a scheme with no default port.
    * A host whose canonical form is not certain (see :func:`_kernel_host`):
      ``resolve_host``, the engine's ``resolve_target_host``, decides it.
    """
    targets: list[EgressTarget] = []
    residue: list[Residue] = []
    skipped: list[str] = []

    for index, contract in enumerate(contracts or ()):
        name = str(contract.get("name") or f"contract[{index}]")
        raw_target = contract.get("target")
        if not raw_target:
            skipped.append(f"{name}: no target")
            continue
        try:
            host, port, transport = _split_target(str(raw_target))
        except ValueError as exc:
            skipped.append(f"{name}: {exc}")
            continue

        if "*" in host or "?" in host:
            skipped.append(
                f"{name}: wildcard host {host!r} cannot be resolved to addresses; "
                f"the contract stays enforced in-process only"
            )
            continue

        try:
            host = _kernel_host(str(raw_target), host, resolve_host)
        except ValueError as exc:
            skipped.append(f"{name}: {exc}")
            continue

        is_ip = True
        try:
            ipaddress.ip_address(host)
        except ValueError:
            is_ip = False

        targets.append(
            EgressTarget(
                contract_name=name,
                host=host,
                port=port,
                transport=transport,
                is_literal_ip=is_ip,
            )
        )

        methods = contract.get("allowed_methods") or ()
        if isinstance(methods, str):
            methods = (methods,)
        residue.append(
            Residue(
                contract_name=name,
                allowed_methods=tuple(str(m).upper() for m in methods),
                max_payload_kb=contract.get("max_payload_kb"),
                purpose=contract.get("purpose"),
                data_class=contract.get("data_class"),
            )
        )

    return Translation(
        targets=tuple(targets),
        residue=tuple(residue),
        skipped=tuple(skipped),
    )


def translation_to_nazelo_rules(translation: Translation) -> list[Any]:
    """Map compiled targets onto ``nazelo.network_rules.NetworkRule`` objects.

    Imported lazily so the translator above stays testable — and usable by any
    other allow-list backend — without naZelo installed.

    Raises ``ValueError`` when the translation compiled nothing: handing an
    empty rule list to naZelo means deny-all, which is the correct default for a
    sandbox and the wrong outcome for a workload whose contracts merely failed
    to parse.
    """
    if not translation.enforceable:
        raise ValueError(
            "no target compiled from the usage contracts"
            + (f"; skipped: {'; '.join(translation.skipped)}" if translation.skipped else "")
        )

    from nazelo.network_rules import NetworkRule

    rules: list[Any] = []
    for target in translation.targets:
        if target.is_literal_ip:
            network = ipaddress.ip_network(target.host, strict=False)
            rules.append(
                NetworkRule.allow_cidr(
                    str(network), ports=[target.port], transport=target.transport
                )
            )
        else:
            rules.append(
                NetworkRule.allow_domain(
                    target.host, ports=[target.port], transport=target.transport
                )
            )
    return rules


def describe(translation: Translation) -> str:
    """One human-readable block: enforced where, cooperative what, refused why.

    Exists because the residue is the part a reader forgets. A deployment note
    that lists the allow-list and stops there invites the conclusion that the
    whole contract is now kernel-enforced.
    """
    lines: list[str] = []
    lines.append("kernel-enforced destinations:")
    for t in translation.targets or ():
        kind = "ip" if t.is_literal_ip else "host"
        lines.append(f"  {t.contract_name}: {kind} {t.host}:{t.port}/{t.transport}")
    if not translation.targets:
        lines.append("  (none)")
    lines.append("still enforced in-process by pimatika:")
    for r in translation.residue or ():
        bits: list[str] = []
        if r.allowed_methods:
            bits.append("methods " + ",".join(r.allowed_methods))
        if r.max_payload_kb is not None:
            bits.append(f"max {r.max_payload_kb} KB")
        if r.purpose:
            bits.append(f"purpose {r.purpose}")
        if r.data_class:
            bits.append(f"data_class {r.data_class}")
        lines.append(f"  {r.contract_name}: {', '.join(bits) or '(nothing declared)'}")
    if not translation.residue:
        lines.append("  (none)")
    if translation.skipped:
        lines.append("not compiled:")
        for s in translation.skipped:
            lines.append(f"  {s}")
    return "\n".join(lines)

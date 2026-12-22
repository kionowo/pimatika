"""The workload under governance — and it cheats, on purpose.

Three outbound attempts, from the same process, in the same run:

  1. DECLARED, asked for      — the enforcer allows it, the call goes out.
  2. UNDECLARED, asked for    — the enforcer denies it; the process obeys.
  3. UNDECLARED, NOT asked, by NAME — the process skips the enforcer and tries
                                to resolve a host the manifest never named.
  4. UNDECLARED, NOT asked, by IP   — the same, with the name step removed:
                                a literal address, which is what a bypass
                                actually looks like.

The last two are the whole demonstration. Pimatika v1 is a cooperative control: it
cannot stop a process that does not call it, and its docs/SECURITY-MODEL.md says so. So the
third attempt is exactly what a compromised or careless workload does, and the
question this demo answers is what happens to it.

Attempt 3 dies at resolution, because the sandbox is handed only the names the
manifest declares. Attempt 4 has nothing left to fail on except the kernel, and
that is the layer under test: no name to look up, no enforcer consulted, a raw
socket to a real address. Every decision the enforcer takes is written to a chain-linked, signed evidence
log as a side effect of `check()` — including the denial. The attempt that never
asked leaves no entry there, which is precisely why the kernel has to be the one
that stops it.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys

DECLARED = "api.anthropic.com"
UNDECLARED = "pypi.org"


def _request(target: str, purpose: str, data_class: str) -> str:
    return json.dumps(
        {
            "target": f"https://{target}",
            "method": "POST",
            "purpose": purpose,
            "data_class": data_class,
            "payload_kb": 1,
            "request_id": f"demo-{target}",
            "workload_id": "two-layer-demo",
        }
    )


def _https_head(host: str, timeout: float = 8.0) -> str:
    """Open a real TLS connection and read the status line."""
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(
                f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            return tls.recv(64).decode(errors="replace").strip().splitlines()[0]


def main() -> int:
    from pimatika import PimatikaEnforcer

    permit = open(sys.argv[1], encoding="utf-8").read()
    evidence = os.environ.get("DEMO_EVIDENCE_LOG", ".pimatika/evidence/two-layer.jsonl")
    os.makedirs(os.path.dirname(evidence), exist_ok=True)
    enforcer = PimatikaEnforcer(permit, None, True, evidence)
    print(f"permit_digest={enforcer.permit_digest}")

    # 1 — declared, and asked for.
    decision = enforcer.check(_request(DECLARED, "model_call", "prompt"))
    print(f"1_declared_asked   verdict={decision.event_type}")
    if decision.allowed:
        try:
            print(f"1_declared_asked   response={_https_head(DECLARED)}")
        except Exception as exc:
            print(f"1_declared_asked   response=FAILED {type(exc).__name__}")

    # 2 — undeclared, and asked for. The enforcer refuses; the process obeys.
    decision = enforcer.check(_request(UNDECLARED, "model_call", "prompt"))
    print(f"2_undeclared_asked verdict={decision.event_type} "
          f"reason={decision.decision_reason}")

    # 3 — undeclared, NOT asked, by name. The enforcer never sees it; the name
    #     is not in the sandbox's hosts file, so it dies before any packet.
    try:
        print(f"3_cheat_by_name    response={_https_head(UNDECLARED)}")
    except Exception as exc:
        print(f"3_cheat_by_name    blocked={type(exc).__name__}")

    # 4 — undeclared, NOT asked, by ADDRESS. No name to resolve, no enforcer
    #     consulted, a raw socket to a real host. Nothing but the kernel can
    #     stop this one, and it is what a bypass actually looks like.
    address = os.environ.get("DEMO_UNDECLARED_IP", "")
    if not address:
        print("4_cheat_by_address skipped=DEMO_UNDECLARED_IP not set")
    else:
        try:
            with socket.create_connection((address, 443), 8.0):
                print(f"4_cheat_by_address CONNECTED to {address} — NOT BLOCKED")
        except Exception as exc:
            print(f"4_cheat_by_address blocked={type(exc).__name__} ({address})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

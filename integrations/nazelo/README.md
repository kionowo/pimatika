# pimatika-nazelo

Compile a **signed permit's** usage contracts into a **naZelo eBPF egress
allow-list**, so that bypassing the in-process enforcer no longer buys a network
connection.

```python
from pimatika_nazelo import permit_to_nazelo_rules, describe

rules, translation = permit_to_nazelo_rules(open("permit.yaml").read())
print(describe(translation))
```

```
kernel-enforced destinations:
  telemetry: host telemetry.example.internal:443/tcp
  inference: host api.anthropic.com:443/tcp
still enforced in-process by pimatika:
  telemetry: methods POST, max 64 KB, purpose fleet_evidence, data_class telemetry
  inference: methods POST, max 512 KB, purpose model_call, data_class prompt
```

The block above is for a permit with two contracts; the permit from
[Getting Started](https://docs.pimatika.dev/GETTING-STARTED/) prints
`reference-data: host api.github.com:443/tcp`. The permit must verify: the MAC
key comes from `LITATOLI_SIGNING_KEY` (or the key file), or
`signing_key_hex=...`.

Then hand `rules` to naZelo as you would any other rule set — `resolve_rules`
turns them into clauses at attach time, and `EbpfEgressController` programs
them, dropping everything unmatched.

## Why it exists

Pimatika is a **cooperative** control on its own: a process that never calls
the enforcer still reaches the network, and the
[security model](https://docs.pimatika.dev/SECURITY-MODEL/) says so. This package
closes that gap for the path where we can close it whole.

Both halves already existed and neither knew about the other. naZelo's
`network_rules.resolve_rules` takes a hostname, resolves it at attach time and
**fails closed** on a resolution failure; `ebpf_egress.EbpfEgressController`
attaches the result per sandbox. No file in naZelo mentioned a permit.

This package is that join, for a workload that already runs inside a naZelo
sandbox. A workload on a bare host, or on an orchestrated node, keeps whatever
filter it already has — that is not our layer to build. For a sandboxed workload this
turns "please call the enforcer" into "the kernel drops anything the manifest
does not name".

## What it does not claim

A kernel allow-list sees **addresses and ports**. It does not see the HTTP
method, the payload ceiling, the declared purpose or the data class; under TLS
it does not even see the path. Those four stay enforced in-process, and the
translation reports them as *residue* rather than dropping them, because a
reader who saw only the rule list would conclude the whole contract had moved
into the kernel.

**The scheme decides the port and the transport, and is then dropped.** Each
scheme the contract model knows — `http`, `https`, `grpc` and the industrial
ones, `modbus`, `s7`, `mqtt`, `mqtts`, `opc.tcp`, `coap`, `coaps`, `dnp3`,
`bacnet`, `enip`, `slmp`, `fins`, `ads` — has a default port (an explicit one wins) and the transport the
protocol runs over: CoAP and BACnet/IP are **UDP**, the rest TCP. A bespoke
scheme on an explicit port is a valid contract with an unknown transport, so it
is refused as untranslatable and stays enforced in-process; TCP or "any" would
both be a guess. The list is checked against the Rust contract and the SaaS
signer by one shared fixture,
[`tests/fixtures/contract_parity.json`](https://github.com/kionowo/pimatika/blob/main/tests/fixtures/contract_parity.json)
in the pimatika repository.
A consumer that must pick a protocol PARSER should read the contract's target
itself, where the scheme is written.

The two layers compose, and neither replaces the other:

| layer | answers | property |
|---|---|---|
| kernel (naZelo) | where may this workload connect at all | not bypassable |
| process (Pimatika) | why, with which method, how much data | the contract |

## Four refusals, on purpose

- **A wildcard host is not compiled.** `*.example.com` has no addresses to
  resolve, and the permissive reading — allow the parent domain — would make the
  kernel's view *wider* than the signed intent. It is skipped with a reason and
  stays enforced in-process only.
- **A host is the one the engine resolved, or it is not compiled.** The rule
  carries the name `pimatika` recognises, read from the binding
  (`resolve_target_host`), never re-read from the target string: `faß.invalid`
  is `xn--fa-hia.invalid` to the engine and `fass.invalid` to Python's IDNA
  codec, another domain. Without the binding, only a plain ASCII name or a
  literal address compiles; a Unicode or percent-encoded host, or an IPv4
  address spelled as a number, is skipped and stays enforced in-process only.
- **An empty translation is an error, not a deny-all.** naZelo reads an empty
  clause list as "drop everything". A workload whose contracts merely failed to
  parse must not be silently cut off from the network it was authorised to
  reach.
- **Nothing is derived from an unverified manifest.** `permit_to_nazelo_rules`
  verifies through the `pimatika` binding — signature, `HUMAN_REQUIRED`
  placeholders, `default_policy: DENY` — before it reads a single contract, and
  raises `PermitNotVerified` when that binding is absent rather than trusting the
  file (it is a dependency of this package, so only a broken install gets
  there). `verify=False` exists for testing the translation itself and says so
  in its name.

## See it before you attach it

```bash
python -m pimatika_nazelo permit.yaml --command "python infer.py"
```

prints the block above, then — only when it would program **exactly** the
rules the manifest grants — the `nazelo run` invocation that carries it. In
practice it refuses: `nazelo run --allow host` carries no port and no
transport, and grants 80 **and** 443 over TCP **and** UDP. An HTTPS contract
signed 443/TCP; that line would also open plain HTTP and UDP on both ports.
The command compares the two rule sets one by one, names what the line would
add and what it would withhold, and exits 1; it exits 2 when the permit does not
verify. It points at the launcher, which hands naZelo the compiled rules
themselves, port and transport included:

```bash
python -m pimatika_nazelo.sandbox permit.yaml "python infer.py" \
    -w "$PWD" -c exec -c fs:read:workspace --timeout 120
```

It verifies the permit (`--key`, else `LITATOLI_SIGNING_KEY`), runs the command
at trust level 2 under the eBPF filter, and prints `nazelo run --json`'s result.
It needs root and naZelo's eBPF tooling, and refuses rather than run unfiltered
(`refused: egress cannot be enforced here [...]`, exit 1). From Python:
`pimatika_nazelo.sandbox.run(permit_yaml, command, workspace=...)`.

## Measured, not asserted

Run from inside a naZelo sandbox whose filter allowed `api.anthropic.com` and
nothing else:

```
allowed = 401   api.anthropic.com   (declared in the manifest — reached, TLS verified)
denied  = 000   pypi.org            (not declared — dropped)
```

By name, no manual addresses. That is the property this package exists for:
bypassing the in-process enforcer no longer buys a connection, because the
kernel drops what the manifest does not name.

The run below is how it was measured, and it is **not** the compiled filter: it
uses `nazelo run --allow`, which (see above) grants ports 80 and 443 over TCP
and UDP where the signed contract names 443/TCP. It shows the name-based drop,
which both share; the launcher above is what programs the contract's exact port
and transport. The first line starts the Docker daemon in the dev container
the measurement ran in; elsewhere, start yours however your host does.

```bash
sudo /usr/local/share/docker-init.sh          # the anchor needs a live daemon
export NAZELO_SIGNING_KEY=$(python -c "print('cd'*32)")

sudo -E env "PATH=$PATH" nazelo run \
    "sh -c 'curl -s -o /dev/null -w \"%{http_code}\n\" https://api.anthropic.com/v1/models;
            curl -s -o /dev/null -w \"%{http_code}\n\" https://pypi.org/simple/'" \
    --trust-level 2 -w . -c exec -c egress -c fs:read:workspace \
    --allow api.anthropic.com --timeout 90 --json
```

**No DNS permission is needed, and that is deliberate.** naZelo resolves the
manifest's names once, to compile the filter, and writes that same mapping into
the sandbox as `/etc/hosts` before the workload starts. The workload resolves
what the manifest names without a single DNS query, so UDP/53 stays shut —
a resolver is egress like any other, and opening it to satisfy `getaddrinfo`
would reopen the tunnelling channel the filter exists to close. A name the
policy does not allow does not resolve at all.

One thing to know: **`nazelo run` needs root here.** The workload is `nsenter`'d
into the anchor's network namespace, which takes CAP_SYS_ADMIN. That is
inherent to joining a namespace, not a packaging gap.

## Install

```bash
pip install pimatika-nazelo
```

It needs CPython 3.12–3.14 (`requires-python = ">=3.12,<3.15"`): pip on another
version refuses it. It brings `pimatika` (the binding that verifies the permit;
without it every permit is refused) and `nazelo` (what the permit is projected
onto). The `[nazelo,verify]` extras still resolve, and add nothing. Running a
workload under the filter needs root and naZelo's eBPF tooling on top; compiling
and printing the allow-list does not.

## The measurement this rests on

naZelo resolves names **once, at attach time**. If a target's address set moves
during a run, the sandbox starts dropping traffic the permit allows — an outage,
not a breach.
[`tools/measure_egress_dns_drift.py`](https://github.com/kionowo/pimatika/blob/main/tools/measure_egress_dns_drift.py)
in the pimatika repository measures it; a first pass (90 samples over 15 minutes, one resolver) found every
inference endpoint stable and only `github.com`, the control, drifting. A
working-day pass is what turns that into a property worth stating.

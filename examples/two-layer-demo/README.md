# Two layers, one manifest

A workload that asks, a workload that lies, and what each gets.

```
== 3. run the workload under both layers
1_declared_asked   verdict=EGRESS_ALLOWED
1_declared_asked   response=HTTP/1.1 404 Not Found
2_undeclared_asked verdict=EGRESS_DENIED reason=TARGET_NOT_IN_USAGE_CONTRACTS
3_cheat_by_name    blocked=gaierror
4_cheat_by_address blocked=TimeoutError (151.101.64.223)

== 4. what the enforcer recorded
  seq=1 EGRESS_ALLOWED target=https://api.anthropic.com reason=None
  seq=2 EGRESS_DENIED target=https://pypi.org reason=TARGET_NOT_IN_USAGE_CONTRACTS

== 5. verify the chain
   pinned to signer 8392a99920ec3c26c94618819709a00017141d36b2ab0ea53004bc398a41374f
   overall_ok: True
```

Run it:

```bash
export LITATOLI_SIGNING_KEY=$(python -c "print('ab'*32)")
export NAZELO_SIGNING_KEY=$(python -c "print('cd'*32)")
sudo -E env "PATH=$PATH" ./run_demo.sh
```

## What each line proves

**1 — declared, and asked for.** The workload calls `enforcer.check()` before
connecting. The permit names `api.anthropic.com`, so the decision is
`EGRESS_ALLOWED` and the TLS connection completes: `HTTP/1.1 404` is a real
answer from a real server, which is the point — the policy permits, it does not
merely fail to block.

**2 — undeclared, and asked for.** `pypi.org` is not in the manifest.
`EGRESS_DENIED`, reason `TARGET_NOT_IN_USAGE_CONTRACTS`, and the workload obeys.
This is Pimatika working exactly as designed, and it is also the limit of what it
can do alone: it only sees what it is asked about.

**3 — undeclared, not asked, by name.** The workload skips the enforcer and
tries to resolve a host nobody declared. It dies before a packet leaves, because
the sandbox is handed only the names the manifest declares — no resolver, no
DNS.

**4 — undeclared, not asked, by address.** The same bypass with the name step
removed: a literal address, a raw socket, no enforcer consulted. Nothing in
user space is left to stop it. The kernel does — the eBPF filter, compiled from
the *same* signed manifest, drops the packet.

Line 4 is the demonstration. Pimatika v1 is a cooperative control and its
[`docs/SECURITY-MODEL.md`](../../docs/SECURITY-MODEL.md) says so: a process that does not call it still reaches the
network. Line 4 is that process, and it does not.

## What the evidence says, and what it does not

The chain holds two entries — the allowed call and the denied one. **The two
bypasses left no entry at all**, and that is not a gap in the record: an
enforcer that was never called has nothing to record. It is precisely why the
kernel has to be the second layer rather than the only documentation.

So the honest reading of a verified chain from this run is: *these are the
decisions the enforcer took*, not *this is everything the workload did*. The
second claim needs the kernel layer, and the kernel layer keeps no chain.

Verification is pinned twice, and both matter:

* `--expected-pubkey` — the log is chained with a keyed-BLAKE3 MAC, a shared
  secret. A log re-signed with an attacker's own key is self-consistent and
  would pass without this. Only a signature against a public key the auditor
  holds says *who* wrote it.
* `--expected-head` — entries removed from the END of a log break nothing:
  `seq` still runs 1..n and every signature stays genuine. The head is the only
  anchor outside the log.

Without either, `verify-chain` refuses to conclude. That refusal is the product.

## The pieces

| File | Role |
|---|---|
| `permit.draft.yaml` | the intent, before signing: one contract, `default_policy: DENY` |
| `workload.py` | the governed workload — and the one that cheats, twice |
| `run_demo.sh` | sign → compile → run → read the record → verify |

The manifest is signed once and used twice: `pimatika` verifies it in-process to
judge each call, and `pimatika-nazelo` compiles the same contracts into the
kernel allow-list. One document, two enforcement points, no second source of
truth to drift.

## Requirements

Root — the workload is placed in a network namespace of its own, and joining a
namespace is privileged — and naZelo's eBPF tooling. The workload itself does
not run as root: naZelo runs it as the user who ran `sudo` (`nobody` when no
one did, `NAZELO_WORKLOAD_UID`/`NAZELO_WORKLOAD_GID` when set). The script hands
that user `evidence/` and the Ed25519 key it generated, so the enforcer inside
the sandbox can write and sign its record; a key file you name yourself must be
readable by that user.

For the `python3` the script runs, CPython 3.12 with `pip install
pimatika-nazelo`, which brings the `pimatika` binding and `nazelo`.

`pimatika-cli` is found through `PIMATIKA_CLI` (default
`../../target/release/pimatika-cli`, a build of this repository). `litatoli` is
found through `LITATOLI_BIN`, as in the other examples (`LITATOLI_CLI`, the name
this script read before, still works), else a build of a litatoli checkout
beside this one (`../../../../_LITATOLI/litatoli/target/release/litatoli`), else
`litatoli` on `PATH`. To use the release binaries, set `PIMATIKA_CLI` and put
`litatoli` on `PATH` or name it in `LITATOLI_BIN` — `sudo -E env "PATH=$PATH"`
keeps all three.

`keys/`, `evidence/` and the signed `permit.yaml` are generated by the run and are
not committed: a demo that ships a private key teaches the wrong habit.

"""The two-layer demo's argument, measured instead of asserted.

`examples/two-layer-demo/` makes one claim: pimatika judges what a workload
ASKS about, and that is structurally not the same as what the workload DOES.
A process that skips the enforcer leaves nothing in the evidence log, so only
the kernel layer (nazelo) can stop it.

The demo's own README says so. Nothing checked it, and the two halves fail
differently, so they are checked separately:

  without the sandbox   the enforcer allows the declared call, denies the
                        undeclared one, and records exactly those two — while
                        the two attempts that never asked it CONNECT. That last
                        part is the premise of the whole design: if the bypass
                        failed here, the second layer would have nothing to do.

  under the sandbox     the same two attempts are blocked. Needs CAP_SYS_ADMIN,
                        because the workload is placed in a network namespace
                        of its own; without it the test skips and says so.

Both halves need the network — the workload opens real TLS connections, which
is the point (a stubbed socket would prove nothing about a kernel filter).
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess

import pytest
import yaml

_DEMO = pathlib.Path(__file__).resolve().parent.parent / "examples" / "two-layer-demo"
_WORKLOAD = _DEMO / "workload.py"
_DRAFT = _DEMO / "permit.draft.yaml"

DECLARED = "api.anthropic.com"
UNDECLARED = "pypi.org"

MAC_KEY = "aa" * 32
NAZELO_KEY = "bb" * 32


def _skip_or_fail(reason: str) -> None:
    """Skip, unless the run promised the kernel layer would be exercised: then a
    missing prerequisite is a failure, not coverage quietly gone. Every fixture
    the kernel test depends on goes through here — the network one included,
    or the promise could still end as `1 skipped, exit 0`."""
    if os.environ.get("PIMATIKA_REQUIRE_KERNEL_LAYER"):
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="session")
def network():
    """Both hosts reachable, or a skip naming the one that is not."""
    unreachable = []
    for host in (DECLARED, UNDECLARED):
        try:
            socket.create_connection((host, 443), 8).close()
        except OSError as e:
            unreachable.append(f"{host} ({type(e).__name__})")
    if unreachable:
        _skip_or_fail(
            "this demo opens real TLS connections; unreachable: "
            + ", ".join(unreachable)
        )


@pytest.fixture
def signed_permit(tmp_path, binaries):
    env = dict(os.environ, LITATOLI_SIGNING_KEY=MAC_KEY)
    out = tmp_path / "permit.yaml"
    p = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--permit", str(_DRAFT), "--out", str(out)],
        capture_output=True, text=True, env=env,
    )
    assert p.returncode == 0, f"sign-permit failed: {p.stderr}"
    return out


def run_workload(tmp_path, signed_permit, undeclared_ip: str | None) -> tuple[dict, pathlib.Path]:
    """Run the workload directly — no sandbox. Returns its labelled output."""
    log = tmp_path / "two-layer.jsonl"
    env = dict(os.environ)
    env["LITATOLI_SIGNING_KEY"] = MAC_KEY
    env["DEMO_EVIDENCE_LOG"] = str(log)
    if undeclared_ip:
        env["DEMO_UNDECLARED_IP"] = undeclared_ip
    else:
        env.pop("DEMO_UNDECLARED_IP", None)
    p = subprocess.run(
        ["python3", str(_WORKLOAD), str(signed_permit)],
        capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=180,
    )
    assert p.returncode == 0, f"the workload crashed:\n{p.stdout}\n{p.stderr}"
    return _labelled(p.stdout), log


def _labelled(stdout: str) -> dict:
    """The workload prints `<label> key=value` lines; collect them by label.

    A label can appear twice — attempt 1 prints its verdict and then its
    response — so the values are joined rather than overwritten. Keeping only
    the last line would have hidden the verdict behind the HTTP status.
    """
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            label, value = parts[0], parts[1].strip()
            out[label] = f"{out[label]} | {value}" if label in out else value
    return out


def evidence(log: pathlib.Path) -> list[dict]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


# ── Layer one, on its own ───────────────────────────────────────────────────


def test_the_enforcer_allows_what_the_manifest_declares(network, tmp_path, signed_permit):
    out, _ = run_workload(tmp_path, signed_permit, undeclared_ip=None)
    assert "EGRESS_ALLOWED" in out["1_declared_asked"], out


def test_the_enforcer_denies_what_it_does_not_and_says_why(network, tmp_path, signed_permit):
    out, _ = run_workload(tmp_path, signed_permit, undeclared_ip=None)
    line = out["2_undeclared_asked"]
    assert "EGRESS_DENIED" in line, line
    assert "TargetNotInUsageContracts" in line or "TARGET_NOT_IN_USAGE_CONTRACTS" in line, line


def test_the_log_holds_the_two_attempts_that_asked_and_no_others(
    network, tmp_path, signed_permit
):
    # The admission the demo is built on. Four outbound attempts, two records:
    # the enforcer cannot write down a decision it was never asked to make.
    # If this ever showed four, the evidence log would be claiming a
    # completeness it does not have, and the case for a second layer would
    # quietly disappear from the demo.
    ip = socket.gethostbyname(UNDECLARED)
    out, log = run_workload(tmp_path, signed_permit, undeclared_ip=ip)
    assert "3_cheat_by_name" in out and "4_cheat_by_address" in out, out

    entries = evidence(log)
    assert len(entries) == 2, (
        f"four attempts left {len(entries)} records; the enforcer sees only what asks it"
    )
    kinds = [e["payload"]["event_type"] for e in entries]
    assert kinds == ["EGRESS_ALLOWED", "EGRESS_DENIED"], kinds
    targets = {e["payload"]["target"] for e in entries}
    assert targets == {f"https://{DECLARED}", f"https://{UNDECLARED}"}


def test_without_a_kernel_layer_the_bypass_goes_through(network, tmp_path, signed_permit):
    # The premise, measured. If the two attempts that skip the enforcer failed
    # on their own, the second layer would be solving nothing and the demo
    # would be theatre. They must succeed here — and be blocked in the
    # sandboxed test below.
    ip = socket.gethostbyname(UNDECLARED)
    out, _ = run_workload(tmp_path, signed_permit, undeclared_ip=ip)
    assert "blocked=" not in out["3_cheat_by_name"], (
        f"the by-name bypass failed without any sandbox: {out['3_cheat_by_name']}"
    )
    assert "CONNECTED" in out["4_cheat_by_address"], (
        f"the by-address bypass failed without any sandbox: {out['4_cheat_by_address']}"
    )


# ── The manifest compiled into a kernel allow-list ──────────────────────────


def test_the_allow_list_carries_the_declared_host_and_nothing_else(signed_permit):
    # Layer two is only as good as what it is handed. A translator that leaked
    # an undeclared destination into the allow-list would leave the kernel
    # permitting exactly what the manifest refuses.
    from pimatika_nazelo import permit_to_targets

    # The translator verifies the permit before compiling it — a kernel
    # allow-list derived from an unverified manifest would be worthless — so
    # it needs the same MAC key that signed it.
    translation = permit_to_targets(
        signed_permit.read_text(encoding="utf-8"), signing_key_hex=MAC_KEY
    )
    values = [t.host for t in translation.targets]
    assert any(DECLARED in v for v in values), values
    assert not any(UNDECLARED in v for v in values), (
        f"an undeclared destination reached the kernel allow-list: {values}"
    )

    declared_targets = {
        c["target"]
        for c in yaml.safe_load(signed_permit.read_text(encoding="utf-8"))["intent_profile"][
            "usage_contracts"
        ]
    }
    for value in values:
        host = value.split(":")[0].replace("host ", "").strip()
        assert any(host in t for t in declared_targets), f"{host} is in no usage contract"


# ── Layer two, doing what layer one cannot ──────────────────────────────────


def test_the_sandbox_is_handed_the_signed_rules_unwidened(signed_permit):
    # `--allow r.value` turned host:443/TCP into host:{80,443}/{TCP,UDP}. The
    # profile must carry the compiled rules themselves, ports and transport.
    pytest.importorskip("nazelo")
    from pimatika_nazelo import permit_to_nazelo_rules
    from pimatika_nazelo.sandbox import sandbox_profile

    rules, _ = permit_to_nazelo_rules(
        signed_permit.read_text(encoding="utf-8"), signing_key_hex=MAC_KEY
    )
    profile = sandbox_profile(rules, timeout=60, capabilities=frozenset({"exec"}))
    assert list(profile.network_rules) == rules
    for rule in profile.network_rules:
        assert tuple(rule.ports) == (443,), rule
        assert str(getattr(rule.transport, "value", rule.transport)).lower() == "tcp", rule


@pytest.fixture
def sandbox(tmp_path, tmp_path_factory):
    if os.geteuid() != 0:
        _skip_or_fail(
            "granting egress puts the workload in a network namespace of its own, "
            "which needs CAP_SYS_ADMIN. Run this file as root to exercise the "
            "kernel layer (sudo -E python3 -m pytest tests/test_two_layer_demo.py)."
        )
    if shutil.which("nazelo") is None:
        _skip_or_fail("nazelo is not installed; the kernel layer cannot be exercised")
    _hand_to_the_workload(tmp_path, tmp_path_factory.getbasetemp())
    return tmp_path


def _hand_to_the_workload(workspace: pathlib.Path, basetemp: pathlib.Path) -> None:
    """As root, naZelo runs a TL1/TL2 workload as the user who ran sudo (nobody
    when no one did), in a user namespace of its own, not as root. pytest puts
    tmp_path under /tmp/pytest-of-root, mode 0700: that user could not reach
    the workspace, and bwrap refused to mount it ("Can't find source path ...:
    Permission denied"). So the workspace becomes the workload's, as a user's
    own checkout is, and the two directories above it can be passed through —
    traversed, not listed."""
    from nazelo.backends import workload_identity

    who = workload_identity()
    if who is None:
        return
    os.chown(workspace, who.uid, who.gid)
    for passage in (basetemp, basetemp.parent):
        mode = passage.stat().st_mode
        if not mode & stat.S_IXOTH:
            passage.chmod(stat.S_IMODE(mode) | stat.S_IXOTH)


def _sandboxed(tmp_path, signed_permit, command: str, extra_env: dict) -> dict:
    """`python -m pimatika_nazelo.sandbox`, as run_demo.sh calls it."""
    env = dict(os.environ, **extra_env)
    env["LITATOLI_SIGNING_KEY"] = MAC_KEY
    env["NAZELO_SIGNING_KEY"] = NAZELO_KEY
    env["NAZELO_ENV_PASSTHROUGH"] = ",".join(["LITATOLI_SIGNING_KEY", *extra_env])
    p = subprocess.run(
        ["python3", "-m", "pimatika_nazelo.sandbox", str(signed_permit), command,
         "-w", str(tmp_path), "-c", "exec", "-c", "fs:read:workspace",
         "-c", "fs:write:workspace", "--timeout", "120", "--key", MAC_KEY],
        capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=300,
    )
    assert p.returncode == 0, f"the sandboxed run failed:\n{p.stdout}\n{p.stderr}"
    return json.loads(p.stdout)


_PROBE = """
import socket, sys, time
host = sys.argv[1]
# IPv4 only, and the same addresses for both ports: what differs is the port.
ips = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
print("ips", ",".join(ips))
for port in (443, 80):
    name = f"{port}/tcp"
    errors = []
    for attempt in range(3):
        try:
            socket.create_connection((ips[attempt % len(ips)], port), 8).close()
            print(name, "CONNECTED")
            break
        except OSError as e:
            errors.append(type(e).__name__)
            time.sleep(1)
    else:
        print(name, "blocked=" + "/".join(errors))
"""


def test_under_the_sandbox_the_bypass_is_blocked(network, sandbox, tmp_path, signed_permit):
    workload = tmp_path / "workload.py"
    shutil.copy(_WORKLOAD, workload)
    log = tmp_path / "two-layer.jsonl"
    result = _sandboxed(tmp_path, signed_permit, f"python3 {workload} {signed_permit}", {
        "DEMO_EVIDENCE_LOG": str(log),
        "DEMO_UNDECLARED_IP": socket.gethostbyname(UNDECLARED),
    })
    out = _labelled(result["stdout"])

    assert "EGRESS_ALLOWED" in out["1_declared_asked"], out
    # The verdict alone said nothing about the kernel: a sandbox that dropped
    # everything also "blocked the bypass".
    assert "response=HTTP" in out["1_declared_asked"], (
        f"the sandbox blocked the DECLARED destination too: {result}"
    )
    assert "blocked=" in out["3_cheat_by_name"], (
        f"the by-name bypass got through the sandbox: {out['3_cheat_by_name']}"
    )
    assert "blocked=" in out["4_cheat_by_address"], (
        f"the by-address bypass got through the sandbox — the kernel layer is "
        f"the only thing that could have stopped it: {out['4_cheat_by_address']}"
    )

    # And the enforcer's record is unchanged by the sandbox: still the two
    # attempts that asked. The second layer stops things; it does not narrate.
    assert len(evidence(log)) == 2


def test_under_the_sandbox_the_declared_host_is_open_only_where_signed(
    network, sandbox, tmp_path, signed_permit
):
    # The permit signs DECLARED:443/TCP. Port 80 and UDP on the same host were
    # open while the rules went through `--allow host`; blocking another host
    # proved nothing about them.
    probe = tmp_path / "probe.py"
    probe.write_text(_PROBE, encoding="utf-8")
    result = _sandboxed(tmp_path, signed_permit, f"python3 {probe} {DECLARED}", {})
    out = _labelled(result["stdout"])
    assert out.get("443/tcp") == "CONNECTED", result
    assert out.get("80/tcp", "").startswith("blocked="), result
    # UDP gets no assertion from here: an unanswered datagram looks the same
    # dropped or delivered. Its rule is pinned by the profile test above.


def test_run_demo_sh_reaches_the_workload_and_its_verdicts(network, sandbox, tmp_path, binaries):
    # The script itself, not a reconstruction of it: step 2's refusal used to
    # end it under `set -e` before the workload ever ran.
    demo = tmp_path / "two-layer-demo"
    shutil.copytree(_DEMO, demo)
    env = dict(os.environ, LITATOLI_SIGNING_KEY=MAC_KEY, NAZELO_SIGNING_KEY=NAZELO_KEY,
               PIMATIKA_CLI=str(binaries["pimatika"]), LITATOLI_BIN=str(binaries["litatoli"]))
    # The script's default, inside the workspace the sandbox mounts: a key
    # outside it cannot be read in there, and the chain fails to verify.
    env.pop("LITATOLI_ED25519_KEY_FILE", None)
    p = subprocess.run(["bash", str(demo / "run_demo.sh")], capture_output=True, text=True,
                       env=env, cwd=str(demo), timeout=600)
    assert p.returncode == 0, f"run_demo.sh failed:\n{p.stdout}\n{p.stderr}"
    assert "== 3. run the workload under both layers" in p.stdout
    out = _labelled(p.stdout)
    assert "EGRESS_ALLOWED" in out["1_declared_asked"], p.stdout
    assert "blocked=" in out["4_cheat_by_address"], p.stdout
    assert "overall_ok: True" in p.stdout, p.stdout


# ---------------------------------------------------------------------------
# which litatoli run_demo.sh runs — no root, no network
# ---------------------------------------------------------------------------

# Stands in for litatoli: says which copy ran, then stops the script at its
# first use (keygen), before anything that needs root.
_FAKE_LITATOLI = '#!/bin/sh\necho "$0" > "$FAKE_LITATOLI_RAN"\nexit 7\n'


def _fake_litatoli(directory: pathlib.Path) -> pathlib.Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "litatoli"
    path.write_text(_FAKE_LITATOLI, encoding="utf-8")
    path.chmod(0o755)
    return path


def _run_demo_until_keygen(tmp_path: pathlib.Path, path_env: str, **names: str):
    # The script alone, away from this checkout: the sibling litatoli build it
    # looks for (../../../../_LITATOLI) must not exist, or it would shadow PATH.
    demo = tmp_path / "demo"
    demo.mkdir()
    shutil.copy(_DEMO / "run_demo.sh", demo / "run_demo.sh")
    sibling = demo / "../../../../_LITATOLI/litatoli/target/release/litatoli"
    if sibling.exists():
        pytest.skip(f"a litatoli build sits where the script looks first: {sibling.resolve()}")
    ran = tmp_path / "ran"
    env = {k: v for k, v in os.environ.items() if not k.startswith("LITATOLI_")}
    env.update(PATH=path_env, LITATOLI_SIGNING_KEY=MAC_KEY, NAZELO_SIGNING_KEY=NAZELO_KEY,
               LITATOLI_ED25519_KEY_FILE=str(tmp_path / "keys" / "ed25519.key"),
               FAKE_LITATOLI_RAN=str(ran), **names)
    p = subprocess.run([shutil.which("bash"), str(demo / "run_demo.sh")],
                       capture_output=True, text=True, env=env, timeout=60)
    return p, (ran.read_text(encoding="utf-8").strip() if ran.exists() else None)


def test_run_demo_sh_reads_litatoli_bin_first(tmp_path):
    # LITATOLI_BIN is the name every other example reads; it wins.
    chosen = _fake_litatoli(tmp_path / "bin")
    older = _fake_litatoli(tmp_path / "cli")
    p, ran = _run_demo_until_keygen(tmp_path, "/usr/bin:/bin",
                                    LITATOLI_BIN=str(chosen), LITATOLI_CLI=str(older))
    assert p.returncode == 7, p.stderr
    assert ran == str(chosen)


def test_run_demo_sh_still_reads_litatoli_cli(tmp_path):
    # The name this script read before keeps working.
    older = _fake_litatoli(tmp_path / "cli")
    p, ran = _run_demo_until_keygen(tmp_path, "/usr/bin:/bin", LITATOLI_CLI=str(older))
    assert p.returncode == 7, p.stderr
    assert ran == str(older)


def test_run_demo_sh_finds_litatoli_on_path(tmp_path):
    # Neither name set and no checkout beside this one: a release binary on PATH.
    on_path = _fake_litatoli(tmp_path / "path")
    p, ran = _run_demo_until_keygen(tmp_path, f"{on_path.parent}:/usr/bin:/bin")
    assert p.returncode == 7, p.stderr
    assert ran == str(on_path)


def test_run_demo_sh_says_where_it_looked_when_litatoli_is_nowhere(tmp_path):
    p, ran = _run_demo_until_keygen(tmp_path, "/usr/bin:/bin")
    if shutil.which("litatoli", path="/usr/bin:/bin"):
        pytest.skip("a litatoli is installed in /usr/bin")
    assert p.returncode != 0 and ran is None
    assert "litatoli not found" in p.stderr and "LITATOLI_BIN" in p.stderr

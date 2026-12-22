"""The script's target rules, read against the fixture the authority is held to.

`cli/tests/second_verifier_agrees.rs` compares whole verdicts on signed bundles.
This covers the rest of `tests/fixtures/contract_parity.json`, whose `accept` is
the Rust verdict: the script keeps its own reading of a target, because it runs
no pimatika code, so that reading is the part that can drift.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
CASES = json.loads((REPO / "tests" / "fixtures" / "contract_parity.json")
                   .read_text(encoding="utf-8"))["cases"]


@pytest.fixture(scope="module")
def vb():
    spec = importlib.util.spec_from_file_location("verify_bundle", REPO / "tools" / "verify_bundle.py")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except ImportError as exc:  # blake3 / cryptography absent
        pytest.skip(f"verifier dependencies missing: {exc}")
    return module


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_a_target_is_judged_as_the_authority_judges_it(vb, case):
    contract = {"name": "c", "target": case["target"], "purpose": "p", "data_class": "d",
                "max_payload_kb": 1}
    if "allowed_methods" in case:
        contract["allowed_methods"] = case["allowed_methods"]
    assert (vb._contract_errors(contract) == []) is case["accept"], vb._contract_errors(contract)


ODD_TARGETS = [
    "https:/x.example", "https:x.example", "HTTPS://X.example", "https://x.example\\y",
    "https:\\\\x.example", "https://x.example?", "https://x.example#", "https://x.example/",
    "https://:443", "https://@x.example", "https://x.example:99999", "https://[::1",
    "https://x.example:0", "weird://h:1", "weird://h", "mailto:a@b", "grpc://s/M/",
    "grpc://s/M", "grpc:/s/M", "modbus://plc/", "modbus://plc/coil", "ws://h:1", "ws:/h:1",
    # Hosts the url crate refuses or rewrites.
    "https://bad host.example", "https://999.1", "https://%FF.example", "https://1.2.3.4",
    "https://0x7f.1", "https://1.2.3.256", "https://1.2.3.4.5", "https://09.1",
    "https://a%2Eb.example", "https://a%25b.example", "https://a<b.example", "https://faß.example",
    "https://[::1]", "https://[::1%eth0]", "https://[zz::1]", "modbus://p%20lc:1",
    "modbus://p<lc:1", "modbus://999.1:1",
    # International hosts where Python's IDNA2003 codec and the url crate's
    # UTS-46 disagreed: the verifier accepted all eight, the engine none.
    "https://a‍b.example", "https://a‌b.example", "https://xn--zz.example",
    "https://xn--.example", "https://xn--a.example", "https://́a.example",
    "https://١٢٣.example", "https://x․y.example",
    # ...and their neighbours, which must keep the engine's verdict too.
    "https://क्‍ष.example", "https://xn--bcher-kva.example",
    "https://XN--BCHER-KVA.example", "https://אa.example", "https://a­b.example",
    "https://ς.example", "https://\U0001f600.example", "https://Ⅳ.example",
    # Assigned in idna 3.20's Unicode 18 tables, not in the engine's: the
    # verifier accepted it on a runner with that idna.
    "https://׈.example", "https://Ｉί׈.example",
]


@pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in python/)",
)
def test_random_international_hosts_get_the_engines_verdict(vb):
    """A fixed-seed sample across scripts, symbols, marks and joiners: a rule the
    list above does not name still has to agree with the engine."""
    import random

    from pimatika import resolve_target_host

    rng = random.Random(20261105)
    pools = [range(0x20, 0x7F), range(0xA0, 0x250), range(0x300, 0x370), range(0x370, 0x400),
             range(0x590, 0x700), range(0x900, 0x980), range(0x2000, 0x2070),
             range(0x2100, 0x2200), range(0x3000, 0x3100), range(0xFF00, 0xFF70),
             range(0x1F300, 0x1F650), range(0x4E00, 0x4E40)]
    disagree = []
    for _ in range(3000):
        label = "".join(chr(rng.choice(rng.choice(pools))) for _ in range(rng.randint(1, 6)))
        if set(label) & set("@/\\?#"):
            continue  # a URL delimiter, not a host: covered by the list above
        target = f"https://{label}.example"
        try:
            resolve_target_host(target)
            accepted = True
        except ValueError:
            accepted = False
        if (vb.target_error(target) is None) is not accepted:
            disagree.append((target, accepted, vb.target_error(target)))
    assert not disagree, disagree[:10]

REFUSED_HOSTS = ["https://bad host.example", "https://999.1", "https://%FF.example"]


@pytest.mark.parametrize("target", REFUSED_HOSTS)
def test_a_host_the_engine_refuses_is_refused(vb, target):
    assert vb.target_error(target) is not None


def test_a_registry_of_another_version_is_refused(vb):
    payload = {"registry_version": "99", "root_pubkey": "a" * 64,
               "issued_at": "2026-01-01T00:00:00Z", "keys": []}
    assert vb.registry_schema_errors(payload) == ["registry_version must be '1', got '99'"]
    assert any("registry_version" in e for e in vb.verify_registry({"payload": payload}, "a" * 64))
    assert vb.registry_schema_errors(dict(payload, registry_version="1")) == []


@pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in python/)",
)
@pytest.mark.parametrize("target", ODD_TARGETS)
def test_an_odd_spelling_gets_the_engines_verdict(vb, target):
    from pimatika import resolve_target_host

    try:
        resolve_target_host(target)
        accepted = True
    except ValueError:
        accepted = False
    assert (vb.target_error(target) is None) is accepted, vb.target_error(target)


def test_a_permit_that_is_not_a_mapping_is_an_error_not_a_crash(vb):
    assert vb.permit_schema_errors(["not", "a", "permit"]) == ["permit must be a mapping"]


def test_the_port_table_is_the_engines(vb):
    source = (REPO / "core" / "src" / "target.rs").read_text(encoding="utf-8")
    for scheme, port in vb.DEFAULT_PORTS.items():
        assert f'"{scheme}"' in source and f"Some({port})" in source, scheme

#!/usr/bin/env python3
"""Independent verifier for a proof bundle or an evidence chain — a second
implementation, on purpose.

Re-verifies a portable proof bundle (manifest.json + permit.yaml + evidence.jsonl
+ registry.json [+ model]), or a bare litatoli evidence log on its own, with
**no litatoli/pimatika code** — only `blake3`
and `cryptography` (`pip install blake3 cryptography pyyaml`). Trust rests on the
format and the math, not on the Rust tooling that produced the evidence. The
canonical forms are byte-identical to the Rust signer/verifier (validated on
200k+ adversarial doubles and the full YAML-1.2 scalar-resolution set); the two
implementations are specified in `docs/BUNDLE-FORMAT.md` (pimatika) and
`docs/FORMAT.md` (litatoli). If the CLI and this script disagree on a genuine
bundle, that is a bug — read the spec.

Usage:
    python3 verify_bundle.py <bundle_dir> --root <root_pubkey_hex>
    python3 verify_bundle.py --chain <log.jsonl> --expected-pubkey <hex> \
                             --expected-head <hex>

Exit 0 = every check passed; 1 = verification failed; 2 = I/O / bad input.

Two modes, because there are two artefacts. A **bundle** is pimatika's, and
carries a manifest, a permit and a signed key registry. A **chain** is litatoli's
and stands alone: a JSONL log and nothing else, pinned by a leaf key rather
than a registry. Verifying one with the other's rules fails a valid artefact —
which is what this script did to every bare log until 2026-09-01.

Chain mode (`--chain`) seconds `litatoli verify-chain`: checks 3 and 4 below,
with the head anchor litatoli specifies (the LAST ENTRY's `blake3_signature`,
not a terminal checkpoint's merkle_root), and it reports both axes of
FORMAT.md §8 in a `proves` field.

Checks (bundle mode — same semantics as `pimatika-cli verify-bundle`, root mode):
  1. registry     — Ed25519 root signature over canonical (sorted-key) payload;
                    embedded root_pubkey == the pinned one.
  2. permit          — Ed25519 over canonical permit bytes; signer registry-authorized
                    (role `permit`) at signed_at; and the schema the Rust loader
                    enforces (default_policy DENY, permit_version, known fields,
                    no unfilled placeholder, valid contracts).
  3. chain        — per entry: strict 1-based seq, prev_hash == previous entry's
                    blake3_signature, Ed25519 over the fixed-order signing
                    payload, signer authorized (role `evidence`) at the entry
                    timestamp; a `checkpoint` entry's Merkle root is recomputed.
  4. head_checkpoint — the log must END with a checkpoint covering every prior
                    entry (a hash-chain cannot detect tail truncation on its own).
  5. cross_anchor — manifest/permit/model digests agree; every ai_inference entry
                    names this permit digest and model digest.

The keyed-BLAKE3 MACs are NOT checked here — they need the operator's secret by
design. Third-party trust rests on the public-key chain above.
"""

import argparse
import ipaddress
import json
import math
import re
import struct
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote_to_bytes, urlsplit

try:
    import blake3
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as e:  # pragma: no cover
    sys.exit(f"missing dependency ({e.name}): pip install blake3 cryptography pyyaml idna")

import yaml

# UTS-46, as the url crate applies it to an international host. Optional: an
# ASCII host never needs it, and without it an international one is refused —
# Python's own `idna` codec is IDNA2003, which accepted hosts the engine refuses.
try:
    import idna as _idna
    from idna import core as _idna_core
except ImportError:  # pragma: no cover
    _idna = None


# ---------------------------------------------------------------------------
# canonical serialization — byte-identical to Rust serde_json
# ---------------------------------------------------------------------------

def serde_float(x: float) -> str:
    """Render an f64 exactly like Rust serde_json (ryu). Non-finite -> null
    (serde_yaml/json cannot carry inf/nan)."""
    if not math.isfinite(x):
        return "null"
    if x == 0.0:
        return "-0.0" if struct.pack("<d", x)[7] & 0x80 else "0.0"
    neg = x < 0.0
    m = -x if neg else x
    r = repr(m)
    if "e" in r or "E" in r:
        mant, exp = re.split("[eE]", r)
        exp = int(exp)
    else:
        mant, exp = r, 0
    ip, _, fp = mant.partition(".")
    raw = ip + fp
    stripped = raw.lstrip("0")
    lead = len(raw) - len(stripped)
    n = len(ip) + exp - lead
    digits = stripped.rstrip("0") or "0"
    k = len(digits)
    E = n - 1
    if -5 <= E <= 15:
        if n <= 0:
            s = "0." + "0" * (-n) + digits
        elif n >= k:
            s = digits + "0" * (n - k) + ".0"
        else:
            s = digits[:n] + "." + digits[n:]
    else:
        mant_s = digits[0] + ("." + digits[1:] if k > 1 else "")
        s = f"{mant_s}e{'+' if E >= 0 else '-'}{abs(E)}"
    return ("-" if neg else "") + s


def _esc(s: str) -> str:
    """JSON string literal, escaped exactly like serde_json (UTF-8 kept)."""
    return json.dumps(s, ensure_ascii=False)


def canon(v) -> str:
    """Canonical JSON of a value: compact, UTF-8, recursively sorted keys,
    serde_json number rendering. Matches serde_json::to_string of the value."""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return serde_float(v)
    if isinstance(v, str):
        return _esc(v)
    if isinstance(v, list):
        return "[" + ",".join(canon(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(
            _esc(k) + ":" + canon(val)
            for k, val in sorted(v.items(), key=lambda kv: kv[0])
        ) + "}"
    raise TypeError(f"non-JSON value in canonical form: {type(v)}")


# ---------------------------------------------------------------------------
# duplicate-key handling — match Rust: serde structs reject duplicate fields
# (entry top-level, registry, manifest); serde_json::Value / serde_yaml are
# last-wins inside the free-form `payload` and the permit.
# ---------------------------------------------------------------------------

def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate JSON key: {k!r}")
        d[k] = v
    return d


def _top_level_dup(raw: str) -> bool:
    """True if the JSON object has a duplicate key at depth 1 (mirrors serde
    rejecting a duplicate struct field; nested `payload` dupes are left to the
    signature, exactly as the Rust side does)."""
    seen = set()
    depth = 0
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == '"':
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == '"':
                    break
                j += 1
            key = raw[i:j + 1]
            k = j + 1
            while k < n and raw[k] in " \t\n\r":
                k += 1
            if depth == 1 and k < n and raw[k] == ":":
                if key in seen:
                    return True
                seen.add(key)
            i = j + 1
            continue
        if c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
        i += 1
    return False


# ---------------------------------------------------------------------------
# YAML 1.2 core-schema loader — matches serde_yaml 0.9 scalar resolution
# ---------------------------------------------------------------------------

class _Yaml12(yaml.SafeLoader):
    pass


_Yaml12.yaml_implicit_resolvers = {}


def _add(tag, rx, firsts):
    _Yaml12.add_implicit_resolver(tag, re.compile(rx, re.X), firsts)


_add("tag:yaml.org,2002:bool", r"^(?:true|True|TRUE|false|False|FALSE)$", list("tTfF"))
_add("tag:yaml.org,2002:int",
     r"^(?:[-+]?(?:0|[1-9][0-9]*) | [-+]?0x[0-9a-fA-F]+ | [-+]?0o[0-7]+ | [-+]?0b[01]+)$",
     list("-+0123456789"))
_add("tag:yaml.org,2002:float",
     r"^(?: [-+]?(?:(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?|[0-9]+[eE][-+]?[0-9]+)"
     r"   | [-+]?\.(?:inf|Inf|INF) | \.(?:nan|NaN|NAN) )$",
     list("-+0123456789."))
_add("tag:yaml.org,2002:null", r"^(?:~|null|Null|NULL|)$", ["~", "n", "N", ""])


def _construct_int(loader, node):
    s = loader.construct_scalar(node).strip()
    neg = s.startswith("-")
    s = s.lstrip("+-")
    pfx = s[:2]
    if pfx in ("0x", "0X"):
        n = int(s[2:], 16)
    elif pfx in ("0o", "0O"):
        n = int(s[2:], 8)
    elif pfx in ("0b", "0B"):
        n = int(s[2:], 2)
    else:
        n = int(s)
    v = -n if neg else n
    if not (-(2 ** 63) <= v <= 2 ** 64 - 1):
        raise ValueError("integer out of range (serde_yaml rejects)")
    return v


def _construct_float(loader, node):
    tok = loader.construct_scalar(node)
    low = tok.lower()
    if "inf" in low or "nan" in low:
        return None                    # .inf/.nan -> null (serde_yaml -> serde_json)
    f = float(tok)
    if not math.isfinite(f):
        return tok                     # a numeric literal that overflows f64 falls back to
                                       # a STRING in serde_yaml (e.g. 1e309) — match it
    return f


def _construct_mapping(loader, node, deep=False):
    # PyYAML keeps the last of two equal keys; the engine refuses them (as
    # serde_yaml, its parser until 0.1.0, did). A permit with one is refused by both.
    loader.flatten_mapping(node)
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise ValueError(f"duplicate key: {key!r}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_Yaml12.construct_mapping = _construct_mapping
_Yaml12.add_constructor("tag:yaml.org,2002:int", _construct_int)
_Yaml12.add_constructor("tag:yaml.org,2002:float", _construct_float)


def yaml_load(text: str):
    return yaml.load(text, Loader=_Yaml12)


# ---------------------------------------------------------------------------
# permit canonicalization — mirrors pimatika::canon
# ---------------------------------------------------------------------------

def reject_anchors(text: str) -> None:
    """Refuse YAML anchors and aliases as the parser sees them (mirrors
    the engine's canon, which reads its parser's event stream). Comments are
    left to the parser too: removing `# …` from the text stripped it from
    INSIDE literal and folded scalars, where it is content."""
    for event in yaml.parse(text, Loader=_Yaml12):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise ValueError("YAML anchors/aliases forbidden")


def normalize(value):
    """null->null, floats forbidden (finite) / inf-nan->null, NFC strings+keys."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        raise ValueError("float forbidden in canonical permit")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = unicodedata.normalize("NFC", str(k))
            # Two keys that are one after NFC: the engine refuses them too.
            if key in out:
                raise ValueError(f"duplicate key after NFC normalisation: {key!r}")
            out[key] = normalize(v)
        return out
    raise ValueError(f"unsupported YAML node: {type(value)}")


def permit_canonical_bytes(yaml_text: str) -> bytes:
    reject_anchors(yaml_text)
    doc = yaml_load(yaml_text)
    pi = doc.get("policy_identity", {})
    if isinstance(pi, dict):
        pi["signature"] = ""
        pi["permit_digest"] = ""
        if "ed25519_signature" in pi:
            pi["ed25519_signature"] = ""
    return canon(normalize(doc)).encode()


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------

def b3_hex(data: bytes) -> str:
    return blake3.blake3(data).hexdigest()


def ed25519_ok(data: bytes, sig_hex: str, pubkey_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex.strip())).verify(
            bytes.fromhex(sig_hex.strip()), data
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def iso_le(a: str, b: str) -> bool:
    for t in (a, b):
        if len(t) != 20 or t[10] != "T" or not t.endswith("Z"):
            raise ValueError(f"bad ISO-8601 UTC timestamp: {t!r}")
    return a <= b


# ---------------------------------------------------------------------------
# 1. registry
# ---------------------------------------------------------------------------

def registry_canonical_payload(p: dict) -> dict:
    """Reconstruct the payload through the known schema — Rust's canonical bytes
    come from serializing the deserialized struct, which DROPS explicit-null
    Option fields (not_after/revoked_at) and unknown fields."""
    out = {
        "registry_version": p["registry_version"],
        "root_pubkey": p["root_pubkey"],
        "issued_at": p["issued_at"],
        "keys": [],
    }
    for k in p.get("keys", []):
        kk = {"pubkey": k["pubkey"], "role": k["role"], "not_before": k["not_before"]}
        if k.get("not_after") is not None:
            kk["not_after"] = k["not_after"]
        if k.get("revoked_at") is not None:
            kk["revoked_at"] = k["revoked_at"]
        out["keys"].append(kk)
    return out


# litatoli_core::trust::REGISTRY_VERSION.
REGISTRY_VERSION = "1"


def registry_schema_errors(payload: dict) -> list:
    """KeyRegistryPayload::validate_schema: a well-signed registry of another
    version, or with malformed keys, is refused before its signature counts."""
    version = payload.get("registry_version")
    if version != REGISTRY_VERSION:
        return [f"registry_version must be '{REGISTRY_VERSION}', got {version!r}"]
    if len(str(payload.get("root_pubkey", "")).strip()) != 64:
        return ["root_pubkey must be 64 hex chars"]
    try:
        iso_le(str(payload.get("issued_at", "")), "9999-12-31T23:59:59Z")
        for k in payload.get("keys", []):
            if len(str(k.get("pubkey", "")).strip()) != 64:
                return [f"key pubkey must be 64 hex chars: {k.get('pubkey')!r}"]
            if not str(k.get("role", "")).strip():
                return ["key role must be non-empty"]
            if k.get("not_after") is not None and not iso_le(k["not_before"], k["not_after"]):
                return [f"key {k['pubkey']} has not_before after not_after"]
            iso_le(str(k.get("not_before", "")), "9999-12-31T23:59:59Z")
    except (ValueError, KeyError, TypeError) as e:
        return [f"registry schema: {e}"]
    return []


def verify_registry(reg: dict, pinned_root: str) -> list:
    payload = reg.get("payload", {})
    errors = registry_schema_errors(payload)
    root = str(payload.get("root_pubkey", ""))
    if root.lower() != pinned_root.strip().lower():
        errors.append(f"registry root_pubkey {root} != pinned root")
    if not ed25519_ok(canon(registry_canonical_payload(payload)).encode(), str(reg.get("signature", "")), root):
        errors.append("registry signature invalid over canonical payload")
    return errors


def authorizes_at(payload: dict, leaf_pubkey: str, role: str, at: str):
    leaf = str(leaf_pubkey).strip().lower()
    rows = [k for k in payload.get("keys", [])
            if str(k.get("pubkey", "")).lower() == leaf and k.get("role") == role]
    if not rows:
        return f"key {leaf[:16]}… not authorized for role {role}"
    # A revocation belongs to the key in this role, not to one row: read every
    # row before accepting a window, so a valid duplicate cannot hide it. The
    # earliest revocation at or before `at` decides — as in litatoli's trust.rs.
    revoked = sorted(k["revoked_at"] for k in rows
                     if k.get("revoked_at") is not None and iso_le(k["revoked_at"], at))
    if revoked:
        return f"key revoked at {revoked[0]}"
    for k in rows:
        if not iso_le(k["not_before"], at):
            continue
        if k.get("not_after") is not None and not iso_le(at, k["not_after"]):
            continue
        return None
    return "outside every validity window for this role"


# ---------------------------------------------------------------------------
# 2. permit
# ---------------------------------------------------------------------------

PERMIT_SCHEMA_VERSION = "0.1"
HUMAN_REQUIRED_PLACEHOLDER = "HUMAN_REQUIRED"
UNFILLED_IDENTITY_PLACEHOLDER = "PLACEHOLDER"

# pimatika_core::target::default_port_for.
DEFAULT_PORTS = {
    "http": 80, "https": 443, "grpc": 443, "modbus": 502, "s7": 102, "mqtt": 1883,
    "mqtts": 8883, "opc.tcp": 4840, "coap": 5683, "coaps": 5684, "dnp3": 20000,
    "bacnet": 47808, "enip": 44818, "slmp": 5007, "fins": 9600, "ads": 48898,
}


def _type(accepts):
    return lambda v, path: [] if accepts(v) else [f"{path}: wrong type"]


_str = _type(lambda v: isinstance(v, str))
_bool = _type(lambda v: isinstance(v, bool))
_u64 = _type(lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 64)
_strings = _type(lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v))
_any = _type(lambda v: True)


def _opt(check):
    return lambda v, path: [] if v is None else check(v, path)


def _struct(fields):
    return lambda v, path: struct_errors(v, path, fields)


def _rows(fields):
    return lambda v, path: ([f"{path} must be a list"] if not isinstance(v, list) else
                            [e for i, row in enumerate(v)
                             for e in struct_errors(row, f"{path}[{i}]", fields)])


def struct_errors(value, path: str, fields: dict) -> list:
    """What serde refuses for one `deny_unknown_fields` struct."""
    if not isinstance(value, dict):
        return [f"{path} must be a mapping"]
    errors = [f"{path}.{k}: unknown field" for k in value if k not in fields]
    for name, (required, check) in fields.items():
        if name in value:
            errors.extend(check(value[name], f"{path}.{name}"))
        elif required:
            errors.append(f"{path}.{name}: missing")
    return errors


# The structs of core/src/permit.rs: field -> (required, check).
_USAGE_CONTRACT = {
    "name": (True, _str), "target": (True, _str),
    "purpose": (False, _opt(_str)), "data_class": (False, _opt(_str)),
    "allowed_methods": (False, _strings), "max_payload_kb": (False, _opt(_u64)),
    "max_rate_per_min": (False, _opt(_u64)), "body_schema": (False, _opt(_str)),
    "allowed_fields": (False, _strings), "blocked_data_classes": (False, _strings),
    "security_policies": (False, _strings), "client_thumbprints": (False, _strings),
    "server_thumbprints": (False, _strings), "terminate_channel": (False, _bool),
}
_FS_RULE = {"path": (True, _str), "class": (False, _opt(_str)), "max_kb": (False, _opt(_u64))}
_FILESYSTEM = {"default_policy": (True, _str), "read": (False, _rows(_FS_RULE)),
               "write": (False, _rows(_FS_RULE))}
_PROCESS = {"default_policy": (True, _str), "allowed_binaries": (False, _strings),
            "env_allow": (False, _strings), "allow_spawn": (False, _bool),
            "observe_spawn": (False, _bool)}
_SECRETS = {"default_policy": (True, _str), "allowed_refs": (False, _strings)}
_SERVICE_EDGE = {"from": (True, _str), "to": (True, _str), "target": (False, _opt(_str))}
_ACTION_CONTRACT = {"action_class": (True, _str), "purpose": (False, _opt(_str)),
                    "hitl": (False, _bool)}
_ACTION_CONTRACTS = {"default_policy": (True, _str),
                     "allowed": (False, _rows(_ACTION_CONTRACT))}
_RUNTIME_CAPABILITIES = {
    "network_egress": (True, _struct({"default_policy": (True, _str)})),
    "filesystem": (False, _opt(_struct(_FILESYSTEM))),
    "process": (False, _opt(_struct(_PROCESS))),
    "secrets": (False, _opt(_struct(_SECRETS))),
    "service_graph": (False, _opt(_struct({"edges": (False, _rows(_SERVICE_EDGE))}))),
    "action_contracts": (False, _opt(_struct(_ACTION_CONTRACTS))),
}
_POLICY_IDENTITY = {
    "permit_digest": (True, _str), "signer_id": (True, _str),
    "trust_anchor": (True, _str), "signature": (True, _str),
    "signature_algorithm": (False, _opt(_str)), "signature_key_id": (False, _opt(_str)),
    "ed25519_signature": (False, _opt(_str)), "ed25519_pubkey": (False, _opt(_str)),
}
_PERMIT = {
    "permit_version": (True, _str), "runtime_identity": (True, _any),
    "workload_identity": (True, _any), "policy_identity": (True, _struct(_POLICY_IDENTITY)),
    "component_scope": (True, _any),
    "intent_profile": (True, _struct({"usage_contracts": (True, _rows(_USAGE_CONTRACT))})),
    "runtime_capabilities": (True, _struct(_RUNTIME_CAPABILITIES)),
    "attestation_proof": (True, _any),
}

def _placeholder_errors(value, path: str) -> list:
    """reject_placeholders_in: a string leaf still holding the template sentinel."""
    if isinstance(value, str):
        v = value.strip()
        if v == UNFILLED_IDENTITY_PLACEHOLDER or v.endswith(":" + UNFILLED_IDENTITY_PLACEHOLDER):
            return [f"{path} is the unfilled '{UNFILLED_IDENTITY_PLACEHOLDER}' placeholder"]
    elif isinstance(value, dict):
        return [e for k, v in value.items() for e in _placeholder_errors(v, f"{path}.{k}")]
    elif isinstance(value, list):
        return [e for i, v in enumerate(value) for e in _placeholder_errors(v, f"{path}[{i}]")]
    return []


# WHATWG URL: what the url crate refuses in a host.
_FORBIDDEN_HOST = set("\x00\t\n\r #/:<>?@[\\]^|")
_FORBIDDEN_DOMAIN = _FORBIDDEN_HOST | {chr(c) for c in range(0x20)} | {"%", "\x7f"}


def _ipv4_number(part: str):
    if part[:2] in ("0x", "0X"):
        digits, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    else:
        digits, base = part, 10
    if digits == "":
        return 0
    try:
        return int(digits, base) if digits.isalnum() and digits.isascii() else None
    except ValueError:
        return None


def _ipv4_error(host: str):
    """The IPv4 parser a special host ending in a number must pass."""
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4 or "" in parts:
        return f"invalid IPv4 address {host!r}"
    numbers = [_ipv4_number(p) for p in parts]
    if None in numbers or any(n > 255 for n in numbers[:-1]):
        return f"invalid IPv4 address {host!r}"
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return f"invalid IPv4 address {host!r}"
    return None


def _domain_to_ascii(domain: str) -> str:
    """UTS-46 ToASCII as the url crate runs it: nontransitional, CheckBidi and
    CheckJoiners on, CheckHyphens and STD3 off. Raises ValueError where it
    fails. An ASCII host with no `xn--` label is returned lowercased, untouched
    otherwise."""
    if domain.isascii() and "xn--" not in domain.lower():
        return domain.lower()
    if _idna is None:
        raise ValueError("the `idna` package is needed to check an international host")
    try:
        mapped = _idna.uts46_remap(domain, std3_rules=False, transitional=False)
    except _idna.IDNAError as e:
        raise ValueError(str(e)) from None
    labels = []
    for label in mapped.split("."):
        if label.startswith("xn--"):
            # An A-label must decode, to something non-ASCII that is already
            # in mapped form: `xn--zz`, `xn--` and `xn--a` do not.
            try:
                label = label[4:].encode("ascii").decode("punycode")
                if not label or label.isascii():
                    raise ValueError
                if _idna.uts46_remap(label, std3_rules=False, transitional=False) != label:
                    raise ValueError
            except (UnicodeError, ValueError, _idna.IDNAError):
                raise ValueError("an xn-- label that is not valid punycode") from None
        labels.append(label)
    bidi = any(unicodedata.bidirectional(c) in ("R", "AL", "AN") for label in labels for c in label)
    out = []
    for label in labels:
        if label and not label.isascii():
            # A code point the `idna` tables know but this interpreter does
            # not: a newer `idna` (3.20, Unicode 18) accepted U+05C8, which the
            # engine's tables do not assign. Refused rather than guessed.
            if any(unicodedata.category(c) == "Cn" for c in label):
                raise ValueError("a code point not assigned in this Python's Unicode tables")
            if unicodedata.normalize("NFC", label) != label:
                raise ValueError("a label not in NFC")
            if unicodedata.category(label[0]).startswith("M"):
                raise ValueError("a label that begins with a combining mark")
            for i, c in enumerate(label):
                if c in "‌‍" and not _idna_core.valid_contextj(label, i):
                    raise ValueError("a joiner outside the context that allows it")
        if bidi and label:
            try:
                _idna_core.check_bidi(label, check_ltr=True)
            except _idna.IDNAError as e:
                raise ValueError(f"the bidi rule: {e}") from None
        out.append(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii"))
    return ".".join(out)


def host_error(netloc: str, special: bool):
    """Why the url crate refuses the host in `netloc`, or None. Userinfo was
    refused before, but an empty one (`https://@host`) is dropped silently."""
    netloc = netloc.rpartition("@")[2]
    if netloc.startswith("["):
        inner, sep, _ = netloc[1:].partition("]")
        try:
            if not sep or "%" in inner:
                raise ValueError
            ipaddress.IPv6Address(inner)
        except ValueError:
            return f"invalid IPv6 address {netloc!r}"
        return None
    host = netloc.rsplit(":", 1)[0] if ":" in netloc else netloc
    if not special:
        # An opaque host: forbidden code points only, no decoding.
        bad = sorted(set(host) & _FORBIDDEN_HOST)
        return f"forbidden character {bad[0]!r} in host" if bad else None
    try:
        decoded = unquote_to_bytes(host).decode("utf-8")
    except UnicodeDecodeError:
        return f"host {host!r} is not UTF-8 once percent-decoded"
    try:
        ascii_host = _domain_to_ascii(decoded)
    except ValueError as e:
        return f"host {host!r} is not a valid international domain: {e}"
    bad = sorted(set(ascii_host) & _FORBIDDEN_DOMAIN)
    if bad:
        return f"forbidden character {bad[0]!r} in host"
    last = [p for p in ascii_host.split(".") if p][-1:] or [""]
    if last[0].isdigit() or re.fullmatch(r"0[xX][0-9a-fA-F]*", last[0]):
        return _ipv4_error(ascii_host)
    return None


def target_error(raw: str):
    """Why pimatika_core::target::resolve refuses a target, or None. The rules,
    not the url crate: a host it would normalize is not normalized here, because
    this check only needs the verdict."""
    text = raw.strip()
    if "?" in text or "#" in text:
        return "a query or fragment is not allowed"
    # WHATWG special schemes: `https:/host` and `https:host` are `https://host`,
    # and a backslash is a slash.
    special = re.match(r"(ftp|https?|wss?):[/\\]*", text, re.IGNORECASE)
    if special:
        text = f"{special[1]}://" + text[special.end():].replace("\\", "/")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as e:
        return str(e)
    scheme = parts.scheme.lower()
    if not scheme or "://" not in text:
        return "no scheme"
    if parts.username or parts.password is not None:
        return "userinfo (credentials) not allowed"
    if not parts.hostname:
        return "empty host"
    bad_host = host_error(parts.netloc, special is not None)
    if bad_host:
        return bad_host
    if port is None and scheme not in DEFAULT_PORTS:
        return f"scheme {scheme} has no default port"
    if scheme == "grpc":
        method = parts.path[1:] if parts.path.startswith("/") else parts.path
        if not method or "/" in method:
            return "grpc target must name exactly one /Method"
    elif parts.path not in ("", "/"):
        return f"{scheme} target must not include a path"
    return None


def _contract_errors(uc: dict) -> list:
    """validate_schema and finish_load, for one usage contract."""
    errors = []
    name, target = uc["name"], uc["target"]
    methods = uc.get("allowed_methods", [])
    head = target.lstrip().lower()
    if head.startswith("grpc://"):
        pass  # the method is in the target; allowed_methods is not consulted
    elif head.startswith(("http://", "https://")):
        if not methods:
            errors.append(f"usage_contract '{name}' allowed_methods must be non-empty")
        for m in methods:
            if not m or not all("A" <= c <= "Z" for c in m):
                errors.append(f"usage_contract '{name}' allowed_methods entry '{m}' "
                              f"must be an uppercase ASCII HTTP verb")
    elif any(not m.strip() for m in methods):
        errors.append(f"usage_contract '{name}' has an empty allowed_methods entry")
    for field in ("purpose", "data_class"):
        value = uc.get(field)
        if value is None:
            errors.append(f"HUMAN_REQUIRED field not completed: usage_contract '{name}' {field}")
        elif value.strip() in ("", HUMAN_REQUIRED_PLACEHOLDER):
            errors.append(f"usage_contract '{name}' {field} must be filled in")
    if uc.get("max_payload_kb") is None:
        errors.append(f"HUMAN_REQUIRED field not completed: usage_contract '{name}' max_payload_kb")
    reason = target_error(target)
    if reason:
        errors.append(f"usage_contract '{name}' has invalid target: {reason}")
    return errors


def permit_schema_errors(doc) -> list:
    """What the Rust loader refuses in a permit whatever its signature says
    (deserialization, validate_schema, finish_load). A signature proves who wrote
    a permit, not that it is one: without this, `default_policy: ALLOW` under a
    good key passed here and failed in the enforcer — a split of verification
    authority, like the empty permit_digest below."""
    errors = struct_errors(doc, "permit", _PERMIT)
    if errors:
        return errors
    if doc["permit_version"] != PERMIT_SCHEMA_VERSION:
        errors.append(f"permit_version must be '{PERMIT_SCHEMA_VERSION}', "
                      f"got '{doc['permit_version']}'")
    required = {
        "runtime_identity": ("runtime_type", "runtime_version", "sandbox", "runtime_digest"),
        "workload_identity": ("service_name", "code_digest", "dependency_digest", "config_digest"),
        "component_scope": ("owner", "environment", "trust_tier", "criticality"),
        "attestation_proof": ("muundo_digest", "merkle_root", "evidence_ref", "signed_at"),
    }
    for section, keys in required.items():
        if not isinstance(doc[section], dict):
            errors.append(f"'{section}' must be a mapping")
            continue
        errors.extend(f"'{section}' missing required field '{k}'"
                      for k in keys if k not in doc[section])
        errors.extend(_placeholder_errors(doc[section], section))
    wid = doc["workload_identity"]
    service = wid.get("service_name") if isinstance(wid, dict) else None
    if isinstance(wid, dict) and "service_name" in wid and not (
            isinstance(service, str) and service and service.strip() == service):
        errors.append("'workload_identity.service_name' must be a non-empty string "
                      "with no leading or trailing whitespace")
    for field in ("signer_id", "trust_anchor"):
        errors.extend(_placeholder_errors(doc["policy_identity"][field],
                                          f"policy_identity.{field}"))
    for uc in doc["intent_profile"]["usage_contracts"]:
        errors.extend(_contract_errors(uc))
    if doc["runtime_capabilities"]["network_egress"]["default_policy"] != "DENY":
        errors.append("network_egress.default_policy must be DENY")
    return errors


def verify_permit(yaml_text: str, registry_payload: dict):
    """(errors, permit_digest, model_digest). The model digest is None when the
    permit does not declare one, and the digests are empty/None for a permit
    Rust would not load, which leaves nothing to anchor against — as there."""
    errors = []
    doc = yaml_load(yaml_text)
    schema_errors = permit_schema_errors(doc)
    if schema_errors:
        return schema_errors, "", None
    pi = doc["policy_identity"]
    sig, pub = pi.get("ed25519_signature"), pi.get("ed25519_pubkey")
    if not sig or not pub:
        return (["permit carries no Ed25519 dual signature"], "", None)
    canonical = permit_canonical_bytes(yaml_text)
    if not ed25519_ok(canonical, sig, pub):
        errors.append("permit ed25519 signature invalid over canonical bytes")
    signed_at = doc.get("attestation_proof", {}).get("signed_at") or registry_payload.get("issued_at", "")
    reason = authorizes_at(registry_payload, pub, "permit", signed_at)
    if reason:
        errors.append(f"permit signer not authorized: {reason}")
    permit_digest = "blake3:" + b3_hex(canonical)
    declared = pi.get("permit_digest", "")
    # Rust's finish_load requires policy_identity.permit_digest to equal the
    # computed digest — an empty or missing declaration is a hard failure, not
    # a skip. Accepting empty here would let this verifier pass a permit the
    # canonical enforcer rejects (a split of verification authority).
    if not declared:
        errors.append("declared permit_digest is empty/missing (expected " f"{permit_digest})")
    elif declared != permit_digest:
        errors.append(f"declared permit_digest {declared} != computed {permit_digest}")
    model_digest = doc["workload_identity"].get("model_digest")
    return errors, permit_digest, model_digest if isinstance(model_digest, str) else None


# ---------------------------------------------------------------------------
# 3. chain + 4. head checkpoint
# ---------------------------------------------------------------------------

def entry_signing_payload(e: dict) -> bytes:
    """Fixed field order — the litatoli EntrySigningPayload struct. key_id and
    algorithm are covered (flipping their value OR name breaks the signature)."""
    parts = [
        '"seq":' + str(e["seq"]),
        '"prev_hash":' + ("null" if e.get("prev_hash") is None else _esc(e["prev_hash"])),
        '"timestamp":' + _esc(e["timestamp"]),
        '"evidence_type":' + _esc(e["evidence_type"]),
        '"payload":' + canon(e["payload"]),
        '"key_id":' + _esc(e["key_id"]),
        '"algorithm":' + _esc(e["algorithm"]),
    ]
    if e.get("ed25519_pubkey") is not None:
        parts.append('"ed25519_alg":"ed25519"')
        parts.append('"ed25519_pubkey":' + _esc(e["ed25519_pubkey"]))
    # `run_id` comes last and only when the entry carries one, so a log that
    # never used the field signs to exactly the same bytes as before it
    # existed. Leaving it out here fails EVERY entry that has one — a
    # verifier that cries forgery over a field it does not know about is
    # worse than no verifier.
    if e.get("run_id") is not None:
        parts.append('"run_id":' + _esc(e["run_id"]))
    # `sig_version` after it, same rule: absent on a format-1 entry, which
    # therefore signs the bytes it always signed.
    if e.get("sig_version") is not None:
        parts.append('"sig_version":' + str(e["sig_version"]))
    return ("{" + ",".join(parts) + "}").encode()


SIG_V2_DOMAIN = b"litatoli:entry-signature:2\n"


def public_signature_message(e: dict):
    """The bytes the Ed25519 signature covers (litatoli FORMAT.md §2.1).

    Format 1 (`sig_version` absent): the canonical payload alone — which leaves
    the entry's own MAC, the value a pinned head is compared with, outside the
    signature. Format 2: domain tag, payload, LF, MAC. Any other version is
    None: refused, never guessed."""
    canonical = entry_signing_payload(e)
    version = e.get("sig_version")
    if version is None:
        return canonical
    if version == 2 and isinstance(e.get("blake3_signature"), str):
        return SIG_V2_DOMAIN + canonical + b"\n" + e["blake3_signature"].encode()
    return None


def merkle_root(leaves: list) -> str:
    def leaf(d):
        return blake3.blake3(b"\x00" + d).digest()

    def node(a, b):
        return blake3.blake3(b"\x01" + a + b).digest()

    if not leaves:
        return "blake3:" + leaf(b"").hex()
    level = [leaf(d) for d in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(node(level[i], right))
        level = nxt
    return "blake3:" + level[0].hex()


def registry_authorizer(registry_payload: dict):
    """Trust mode `registry`: the signer must be authorized for role `evidence`
    at the entry's own timestamp, by a registry rooted in a pinned key."""
    def check(pubkey: str, timestamp: str):
        return authorizes_at(registry_payload, pubkey, "evidence", timestamp)
    return check


def pinned_leaf_authorizer(expected_pubkey: str):
    """Trust mode `pinned-leaf`: every entry must embed exactly this key.
    litatoli's default, and the only one a bare log supports — there is no
    registry beside it to rotate through."""
    want = str(expected_pubkey).strip().lower()
    def check(pubkey: str, timestamp: str):
        if str(pubkey).strip().lower() != want:
            return f"entry key {str(pubkey)[:16]}… is not the pinned key {want[:16]}…"
        return None
    return check


def unpinned_authorizer():
    """Trust mode `unpinned`: self-consistency only. A log forged end to end by
    one key passes this — which is why the report says so rather than leaving
    the caveat to the manual (FORMAT.md §8)."""
    def check(pubkey: str, timestamp: str):
        return None
    return check


def verify_chain(entries: list, authorize) -> list:
    errors = []
    for i, e in enumerate(entries):
        seq = e.get("seq")
        if seq != i + 1:
            errors.append(f"position {i}: seq {seq}, expected {i + 1}")
        if i == 0:
            if e.get("prev_hash") is not None:
                errors.append("first entry must not carry prev_hash")
        elif e.get("prev_hash") != entries[i - 1].get("blake3_signature"):
            errors.append(f"seq {seq}: prev_hash mismatch")
        sig, pub = e.get("ed25519_signature"), e.get("ed25519_pubkey")
        if not sig or not pub:
            errors.append(f"seq {seq}: no Ed25519 signature (third party cannot verify)")
            continue
        message = public_signature_message(e)
        if message is None:
            errors.append(f"seq {seq}: signature format {e.get('sig_version')!r} is not one "
                          f"this verifier knows")
        elif not ed25519_ok(message, sig, pub):
            errors.append(f"seq {seq}: ed25519 signature invalid")
        reason = authorize(pub, e["timestamp"])
        if reason:
            errors.append(f"seq {seq}: signer not authorized: {reason}")
        if e.get("evidence_type") == "checkpoint":
            cp, covered = e["payload"], entries[:i]
            if cp.get("entry_count") != len(covered):
                errors.append(f"checkpoint seq {seq}: entry_count {cp.get('entry_count')} != {len(covered)}")
            expect_through = covered[-1]["seq"] if covered else 0
            if cp.get("through_seq") != expect_through:
                errors.append(f"checkpoint seq {seq}: through_seq mismatch")
            root = merkle_root([c["blake3_signature"].encode() for c in covered])
            if cp.get("merkle_root") != root:
                errors.append(f"checkpoint seq {seq}: merkle_root {cp.get('merkle_root')} != recomputed {root}")
        if e.get("evidence_type") == "legacy_commitment":
            errors += [f"legacy commitment seq {seq}: {m}"
                       for m in check_legacy_commitment(entries, i)]
    return errors


LEGACY_LEAF_DOMAIN = b"litatoli:legacy-entry:1\n"


def legacy_commitment(entries: list) -> str:
    """Merkle root over each entry's canonical content AND MAC (FORMAT.md §2.2).
    A checkpoint covers MAC strings only, which a substitution keeps."""
    return merkle_root([LEGACY_LEAF_DOMAIN + entry_signing_payload(c) + b"\n"
                        + str(c.get("blake3_signature", "")).encode() for c in entries])


def check_legacy_commitment(entries: list, i: int) -> list:
    e, covered = entries[i], entries[:i]
    p = e.get("payload") or {}
    errs = []
    if e.get("sig_version") != 2 or not e.get("ed25519_signature"):
        errs.append("legacy_commitment_unsigned: its signature must cover its MAC (format 2)")
    if p.get("version") != 1:
        return errs + [f"legacy_commitment_malformed: version {p.get('version')!r}"]
    want_through = covered[-1]["seq"] if covered else 0
    if p.get("entry_count") != len(covered) or p.get("through_seq") != want_through:
        errs.append(f"legacy_commitment_mismatch: covers {p.get('entry_count')} entries through "
                    f"seq {p.get('through_seq')}; {len(covered)} through seq {want_through} precede it")
    if p.get("commitment") != legacy_commitment(covered):
        errs.append("legacy_commitment_mismatch: the entries before it are not the ones it was "
                    "made over — one was replaced, edited or moved")
    return errs


def assess_positions(entries: list, chain_ok: bool) -> dict:
    """The third axis of FORMAT.md §8, for both modes: is every entry in its
    place? A format-1 entry's signature covers its content and not its MAC, so
    without a verified legacy commitment after it, another entry signed by the
    same key could stand in for it. A pinned head, a head checkpoint or a
    witness says nothing about that — they all compare MACs — so nothing here
    reads them: limited stays limited whatever else passed."""
    unbound = unbound_seqs(entries)
    if unbound:
        text = (f"LIMITED chain integrity — the format-1 entries (seq "
                f"{', '.join(map(str, unbound))}) are signed, but not bound to their "
                f"positions: another entry signed by the same key could stand in for one. "
                f"Run `seal-legacy` with the MAC key to bind them")
    else:
        text = "chain integrity"
    return {
        "positions_bound": chain_ok and not unbound,
        "unbound_seqs": unbound,
        "integrity": "limited" if unbound else "full",
        "text": text,
    }


def unbound_seqs(entries: list) -> list:
    """Format-1 entries no legacy commitment after them covers: their content
    is not bound to their position (FORMAT.md §2.1)."""
    upto = max((i for i, e in enumerate(entries)
                if e.get("evidence_type") == "legacy_commitment"), default=0)
    return [e.get("seq") for i, e in enumerate(entries)
            if i >= upto and not (e.get("sig_version") == 2 and e.get("ed25519_signature"))]


def verify_head_checkpoint(entries: list, expected_head=None) -> list:
    """A hash-chain cannot detect tail truncation; require a trailing checkpoint
    covering every preceding entry (verify_chain validated its Merkle coverage).
    Pinning `expected_head` (the terminal checkpoint's merkle_root, out of band)
    additionally closes ROLLBACK to a prior valid checkpoint."""
    if not entries:
        return ["empty evidence log"]
    last = entries[-1]
    if last.get("evidence_type") != "checkpoint":
        return [f"log must end with a checkpoint (anti-truncation); last is {last.get('evidence_type')!r}"]
    if expected_head is not None:
        got = last.get("payload", {}).get("merkle_root", "")
        if got != expected_head.strip():
            return [f"head merkle_root {got} != pinned --expect-head {expected_head.strip()} (rollback/truncation)"]
    return []


def verify_chain_head(entries: list, expected_head=None) -> list:
    """The bare-log anti-truncation anchor (litatoli FORMAT.md §1): the pinned
    head is the LAST ENTRY's `blake3_signature`, recorded out of band when the
    log was closed.

    Not the same anchor as `verify_head_checkpoint` above, which is pimatika's:
    there a bundle must END with a checkpoint and the pin is that checkpoint's
    `merkle_root`. A bare evidence log is not required to carry a checkpoint at
    all, so requiring one here would fail every valid log that has none."""
    if not entries:
        return ["empty evidence log"]
    got = str(entries[-1].get("blake3_signature", "")).lower()
    want = str(expected_head).strip().lower()
    if got != want:
        return [f"head mismatch: expected {want}, log ends at "
                f"{got or 'nothing (empty log)'} ({len(entries)} entries). Entries have been "
                f"removed from the end of this log, or it is not the log you pinned."]
    # A match proves nothing unless the last entry's signature covers its MAC
    # (format 2): in format 1, a log cut short can carry the old head in its
    # new last entry and every signature still verifies. The signature itself
    # is checked by verify_chain.
    last = entries[-1]
    if last.get("sig_version") != 2 or not last.get("ed25519_signature"):
        return ["head_unauthenticated: the head matches, but the last entry's signature does "
                "not cover it (signature format 1, or no signature), so anyone able to edit "
                "the file could have written it there; completeness is NOT established."]
    return []


# ---------------------------------------------------------------------------
# 5. cross-anchor
# ---------------------------------------------------------------------------

def verify_cross_anchor(bundle: Path, manifest: dict, permit_digest: str,
                        permit_model_digest: str, entries: list) -> list:
    errors = []
    md = manifest.get("model_digest", "")
    # Absent is a failure, as in Rust's check_cross_anchor, not a skipped check.
    if permit_model_digest is None:
        errors.append("permit has no workload_identity.model_digest")
    elif permit_model_digest != md:
        errors.append(f"manifest.model_digest {md} != permit {permit_model_digest}")
    if manifest.get("model"):
        disk = "blake3:" + b3_hex((bundle / manifest["model"]).read_bytes())
        if disk != md:
            errors.append(f"bundled model digest {disk} != manifest {md}")
    ai = 0
    for e in entries:
        if e.get("evidence_type") != "ai_inference":
            continue
        ai += 1
        if e["payload"].get("permit_digest") != permit_digest:
            errors.append(f"seq {e['seq']}: permit_digest != permit")
        if e["payload"].get("model_digest") != md:
            errors.append(f"seq {e['seq']}: model_digest != manifest")
    if ai == 0:
        errors.append("no ai_inference entries in the evidence log")
    return errors


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def _witness_token(public: bool):
    """The bearer token for an HTTP witness: LITATOLI_WITNESS_TOKEN, else the
    file LITATOLI_WITNESS_TOKEN_FILE names — the same variables as the litatoli
    CLI. None for a witness declared public, without reading the environment:
    a token kept there for another witness must not reach one that did not ask
    for it. An error when neither applies, because the managed witness answers
    every unauthenticated call with 401."""
    import os
    if public:
        return None
    tok = os.environ.get("LITATOLI_WITNESS_TOKEN", "").strip()
    if not tok and os.environ.get("LITATOLI_WITNESS_TOKEN_FILE"):
        tok = Path(os.environ["LITATOLI_WITNESS_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    if tok:
        if any(c.isspace() or ord(c) < 32 for c in tok):
            raise ValueError("the witness token contains spaces or control characters")
        return tok
    raise ValueError("an http(s) witness needs a credential: set LITATOLI_WITNESS_TOKEN "
                     "(or LITATOLI_WITNESS_TOKEN_FILE), or pass --public-witness")


def _witness_latest(spec: str, workload_id: str, witness_pubkey: str = "", public: bool = False):
    """Fetch the witness's latest signed head for a workload. Returns a
    (head_dict, verified) tuple or None. Backends: file:<path> | http(s)://…"""
    import subprocess
    if spec.startswith("file:"):
        # A local file registry stores raw heads — no witness signature exists
        # to check a pin against.  Silently ignoring --witness-pubkey here
        # would report the pinned semantics without enforcing them (the Rust
        # verifier enforces the pin on this backend via its local signing
        # key), so a supplied pin fails closed instead.
        if witness_pubkey.strip():
            raise ValueError(
                "the file: witness backend carries no witness signature; "
                "--witness-pubkey cannot be enforced — use an http(s) witness "
                "or rekor:, or drop the pin to trust the file as-is"
            )
        path = Path(spec[len("file:"):])
        best = None
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                h = json.loads(line)
                if h.get("workload_id") == workload_id and (best is None or h["seq"] > best["seq"]):
                    best = h
        # a local file registry carries no witness signature — it is trusted as a file
        return (best, True) if best else None
    if spec.startswith("http://") or spec.startswith("https://"):
        enc = workload_id.replace(":", "%3A")
        url = spec.rstrip("/") + f"/latest?workload_id={enc}"
        code, body = _curl([url], bearer=_witness_token(public))
        if code == "404":
            return None
        if not code.startswith("2"):
            raise ValueError(f"witness latest HTTP {code}: {body}")
        wh = json.loads(body)
        return (wh, wh)  # (WitnessedHead, needs-signature-check)
    raise ValueError(f"unknown witness backend {spec!r} (use file:<path> or http(s)://…)")


def _receipt_bytes(head: dict, namespace: str, observed_at: str) -> bytes:
    """The bytes a witness receipt signs (litatoli FORMAT.md §7.2): the head,
    the namespace it was recorded in, observed_at and the version."""
    keep = {k: head[k] for k in
            ("workload_id", "seq", "merkle_root", "head_hash", "evidence_pubkey", "timestamp")}
    return canon({"head": keep, "namespace": namespace, "observed_at": observed_at,
                  "receipt_version": 1}).encode()


def verify_freshness(bundle_head: dict, spec: str, witness_pubkey: str,
                     public_witness: bool = False, witness_namespace: str = None) -> dict:
    """Tier-2: reject rollback/truncation by comparing the bundle head against the
    witnessed latest head (mirrors litatoli::witness::check_freshness).

    `witness_namespace` is the timeline the head must have been recorded in —
    the producer's tenant on the managed witness — given out of band. A
    receipt is refused without it or from another namespace."""
    if spec.startswith("rekor:"):
        # Public transparency log — different proof model (mirrors
        # litatoli::rekor::check_freshness). witness_pubkey optionally pins the
        # log's key fingerprint (logID).
        return verify_freshness_rekor(bundle_head, spec, witness_pubkey or None)
    try:
        res = _witness_latest(spec, bundle_head["workload_id"], witness_pubkey, public_witness)
    except Exception as e:
        return {"ok": False, "status": "witness_error", "detail": str(e)}
    if res is None:
        return {"ok": False, "status": "no_record",
                "detail": "witness has no head for this workload; cannot prove freshness"}
    wh, sig_src = res
    head = wh["head"] if "head" in wh else wh
    observed_at = None  # reported once the signature and the namespace are checked
    extra = {}
    if isinstance(sig_src, dict):  # http: verify the witness signature
        wpk = str(wh.get("witness_pubkey", ""))
        if wpk.strip().lower() != witness_pubkey.strip().lower():
            return {"ok": False, "status": "wrong_witness_key",
                    "detail": f"witnessed by {wpk} but pinned {witness_pubkey}"}
        version, namespace = wh.get("receipt_version"), wh.get("namespace")
        if version != 1 or not isinstance(namespace, str):
            return {"ok": False, "status": "bad_witness_signature",
                    "detail": f"receipt version {version!r} with namespace {namespace!r} is "
                              f"not a receipt this verifier knows"}
        signed = _receipt_bytes(head, namespace, str(wh.get("observed_at", "")))
        if not ed25519_ok(signed, str(wh.get("witness_signature", "")), wpk):
            return {"ok": False, "status": "bad_witness_signature",
                    "detail": "witness signature does not verify"}
        expected = (witness_namespace or "").strip()
        if not expected:
            return {"ok": False, "status": "namespace_unpinned",
                    "detail": f"the witness signed this head as recorded in namespace "
                              f"{namespace!r}, and no expected namespace was given "
                              f"(pass --witness-namespace)"}
        if expected != namespace:
            return {"ok": False, "status": "wrong_namespace",
                    "detail": f"the witness recorded this head in namespace {namespace!r}, "
                              f"not the expected {expected!r}"}
        extra = {"namespace": namespace}
        observed_at = wh.get("observed_at")
    if head.get("workload_id") != bundle_head["workload_id"]:
        return {"ok": False, "status": "fork", "detail": "witnessed head is a different workload"}
    ws, bs = head["seq"], bundle_head["seq"]
    if ws > bs:
        return {"ok": False, "status": "rollback",
                "detail": f"witness latest seq {ws} > bundle seq {bs} — later evidence truncated",
                "witnessed_seq": ws, "bundle_seq": bs}
    if ws == bs:
        if head.get("merkle_root") == bundle_head["merkle_root"] and head.get("head_hash") == bundle_head["head_hash"]:
            out = {"ok": True, "status": "ok", "witnessed_seq": ws, "bundle_seq": bs, **extra}
            if observed_at:
                out["observed_at"] = observed_at
            return out
        return {"ok": False, "status": "fork", "detail": "same seq, different head (equivocation)",
                "witnessed_seq": ws, "bundle_seq": bs}
    out = {"ok": True, "status": "ok_bundle_ahead",
           "detail": f"bundle seq {bs} ahead of witness seq {ws}", "witnessed_seq": ws,
           "bundle_seq": bs, **extra}
    if observed_at:
        out["observed_at"] = observed_at
    return out


# ---------------------------------------------------------------------------
# Rekor / Sigstore public-log freshness (mirrors litatoli::rekor)
# ---------------------------------------------------------------------------

_REKOR_DEFAULT = "https://rekor.sigstore.dev"
_REKOR_ANCHOR_DOMAIN = b"litatoli-head-witness\x00"
_REKOR_PREDICATE_TYPE = "https://litatoli.dev/head/v1"


def _rekor_url(spec: str) -> str:
    rest = spec[len("rekor:"):]
    url = rest if rest else _REKOR_DEFAULT
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError(f"rekor URL must be http(s):// (got {url!r})")
    return url.rstrip("/")


def _rekor_anchor(workload_id: str) -> str:
    import hashlib
    return hashlib.sha256(_REKOR_ANCHOR_DOMAIN + workload_id.encode()).hexdigest()


def _rekor_head_statement_bytes(head: dict) -> bytes:
    """Canonical in-toto Statement bytes whose sha256 is Rekor's payloadHash —
    byte-identical to litatoli::rekor::head_statement_bytes (canon = serde_json)."""
    predicate = {k: head[k] for k in
                 ("workload_id", "seq", "merkle_root", "head_hash", "evidence_pubkey", "timestamp")}
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "litatoli-head",
                     "digest": {"sha256": _rekor_anchor(head["workload_id"])}}],
        "predicateType": _REKOR_PREDICATE_TYPE,
        "predicate": predicate,
    }
    return canon(stmt).encode()


# Seconds curl may take per request. A module value so a test can shorten it.
_CURL_MAX_TIME = 20


def _curl(args: list, body: str = None, bearer: str = None):
    """(http_status, body) for one request — or an exception when curl did not
    complete it. A timeout or a reset still prints a status (often `000`), so
    the printed status alone cannot tell an answer from a transfer that died
    (mirrors litatoli::witness::curl)."""
    import os
    import subprocess
    import tempfile
    header = []
    hdr_path = None
    if bearer is not None:
        # A mode-0600 header file, read by curl with -H @path: the credential
        # never appears in curl's argument list (/proc/<pid>/cmdline).
        fd, hdr_path = tempfile.mkstemp(prefix="litatoli-witness-", suffix=".hdr")
        with os.fdopen(fd, "w") as f:
            f.write(f"Authorization: Bearer {bearer}\n")
        header = ["-H", "@" + hdr_path]
    try:
        r = subprocess.run(["curl", "-sS", "--max-time", str(_CURL_MAX_TIME),
                            "-w", "\n%{http_code}", *header, *args],
                           input=body, capture_output=True, text=True)
    finally:
        if hdr_path:
            os.unlink(hdr_path)
    if r.returncode != 0:
        raise ValueError(f"curl did not complete the request to {args[-1]} "
                         f"(exit {r.returncode}): {r.stderr.strip()}")
    out = r.stdout
    code = out.rsplit("\n", 1)[-1].strip()
    payload = out[: out.rfind("\n")] if "\n" in out else out
    return code, payload


def _rekor_curl(method: str, url: str, body: str = None):
    args = ["-X", method]
    if body is not None:
        args += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    return _curl(args + [url], body)


def _pem_to_der(pem: str) -> bytes:
    """Strip PEM armor and base64-decode to the DER bytes."""
    import base64
    b64 = "".join(l.strip() for l in pem.splitlines()
                  if l.strip() and not l.startswith("-----"))
    return base64.b64decode(b64)


def _rekor_log_id_from_pem(pem: str) -> str:
    """A log's logID = sha256 of its DER public key. Computed from the FETCHED
    key so a pin binds the key actually used for SET verification (a MITM
    endpoint cannot substitute its own key and still satisfy the pin)."""
    import hashlib
    return hashlib.sha256(_pem_to_der(pem)).hexdigest()


def _ed25519_spki_der(pubkey_hex: str) -> bytes:
    """Ed25519 SubjectPublicKeyInfo DER: fixed 12-byte prefix + raw 32-byte key
    (mirrors litatoli::rekor::ed25519_spki_pem)."""
    raw = bytes.fromhex(pubkey_hex)
    if len(raw) != 32:
        raise ValueError(f"bad evidence pubkey length {len(raw)}")
    return bytes([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
                  0x03, 0x21, 0x00]) + raw


def _rekor_verify_set(entry: dict, log_key_pem: str) -> bool:
    """ECDSA-P256-SHA256 (DER) over sorted-key {body,integratedTime,logID,logIndex}."""
    import base64
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    try:
        set_b64 = entry["verification"]["signedEntryTimestamp"]
        msg = canon({"body": entry["body"], "integratedTime": entry["integratedTime"],
                     "logID": entry["logID"], "logIndex": entry["logIndex"]}).encode()
        pk = load_pem_public_key(log_key_pem.encode())
        pk.verify(base64.b64decode(set_b64), msg, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def _rekor_fetch_log_pubkey(url: str) -> str:
    kc, log_key_pem = _rekor_curl("GET", url + "/api/v1/log/publicKey")
    if not kc.startswith("2"):
        raise ValueError(f"rekor log/publicKey HTTP {kc}")
    return log_key_pem

def _rekor_node_hash(left: bytes, right: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rekor_verify_audit_path(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    """Verify the RFC 6962 inclusion path for one leaf in the stated tree."""
    if size <= 0 or index < 0 or index >= size:
        raise ValueError("inclusion proof has an out-of-range index or empty tree")
    fn, sn = index, size - 1
    root = leaf
    for sibling in path:
        if fn & 1 or fn == sn:
            root = _rekor_node_hash(sibling, root)
            while fn != 0 and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            root = _rekor_node_hash(root, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("inclusion proof path is too short")
    return root


def _rekor_verify_signed_checkpoint(checkpoint: str, log_key_pem: str,
                                    expected_log_id: str, tree_size: int,
                                    root_hash: bytes) -> None:
    import base64
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    if checkpoint.count("\n\n") != 1:
        raise ValueError("checkpoint lacks one note-signature separator")
    header, signatures = checkpoint.split("\n\n", 1)
    signed_header = (header + "\n").encode()
    lines = header.split("\n")
    if len(lines) < 3 or not lines[0].strip():
        raise ValueError("checkpoint header is malformed")
    try:
        checkpoint_size = int(lines[1])
        checkpoint_root = base64.b64decode(lines[2], validate=True)
    except (ValueError, TypeError) as e:
        raise ValueError(f"checkpoint tree size/root is malformed: {e}")
    if checkpoint_size != tree_size or checkpoint_root != root_hash:
        raise ValueError("signed checkpoint size/root disagrees with inclusion proof")
    key_id = bytes.fromhex(expected_log_id)
    if len(key_id) != 32:
        raise ValueError("Rekor log ID is not a SHA-256 digest")
    pk = load_pem_public_key(log_key_pem.encode())
    matched = False
    for line in signatures.splitlines():
        if not line.startswith("— "):
            raise ValueError("checkpoint signature line is malformed")
        fields = line[2:].split()
        if len(fields) != 2:
            raise ValueError("checkpoint signature line has unexpected fields")
        try:
            raw = base64.b64decode(fields[1], validate=True)
        except ValueError as e:
            raise ValueError(f"checkpoint signature is not base64: {e}")
        if len(raw) < 5:
            raise ValueError("checkpoint signature is too short")
        if raw[:4] != key_id[:4]:
            continue
        try:
            pk.verify(raw[4:], signed_header, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as e:
            raise ValueError("checkpoint signature did not verify") from e
        matched = True
        break
    if not matched:
        raise ValueError("checkpoint has no signature for the fetched Rekor key")


def _rekor_verify_inclusion(entry: dict, log_key_pem: str, expected_log_id: str) -> int:
    import base64
    import hashlib
    try:
        proof = entry["verification"]["inclusionProof"]
        index = int(proof["logIndex"])
        size = int(proof["treeSize"])
        root = bytes.fromhex(proof["rootHash"])
        hashes = [bytes.fromhex(h) for h in proof["hashes"]]
        body = base64.b64decode(entry["body"], validate=True)
        checkpoint = proof["checkpoint"]
    except (KeyError, ValueError, TypeError) as e:
        raise ValueError(f"malformed inclusion proof: {e}") from e
    if index != int(entry["logIndex"]):
        raise ValueError("inclusionProof logIndex disagrees with entry")
    if len(root) != 32 or any(len(h) != 32 for h in hashes):
        raise ValueError("inclusion proof hash has the wrong size")
    leaf = hashlib.sha256(b"\x00" + body).digest()
    if _rekor_verify_audit_path(leaf, index, size, hashes) != root:
        raise ValueError("Merkle audit path does not produce inclusionProof rootHash")
    if not isinstance(checkpoint, str):
        raise ValueError("inclusionProof checkpoint is not a signed checkpoint string")
    _rekor_verify_signed_checkpoint(checkpoint, log_key_pem, expected_log_id, size, root)
    return size



def _rekor_enumerate(url: str, anchor: str, log_key_pem: str,
                     expected_verifier_der: bytes = None):
    """``(entries, unauthenticated)`` for a workload anchor: ``entries`` is
    ``[(log_index, payload_hash, log_id, tree_size)]`` signed by the expected
    key, each with a verified SET, inclusion path, and signed checkpoint;
    ``unauthenticated`` lists the uuids whose SET did not verify.

    Every ID returned by the unauthenticated search index must be readable. This
    establishes processing of those returned IDs, not completeness of the index.

    An entry is authenticated before it is set aside as another signer's: the
    verifier list is inside the body the SET signs, and read from an
    unauthenticated body it is whatever the endpoint chose to say.
    (Mirrors litatoli::rekor::enumerate.)
    """
    import base64
    code, body = _rekor_curl("POST", url + "/api/v1/index/retrieve",
                             json.dumps({"hash": "sha256:" + anchor}))
    if code == "404":
        return [], []
    if not code.startswith("2"):
        raise ValueError(f"rekor index/retrieve HTTP {code}: {body}")
    try:
        uuids = json.loads(body)
    except json.JSONDecodeError as e:
        raise ValueError(f"rekor index/retrieve answered something that is not a list: {e}")
    if not isinstance(uuids, list):
        raise ValueError("rekor index/retrieve answered something that is not a list")

    def _verifier_der(sig: dict) -> bytes:
        try:
            return _pem_to_der(base64.b64decode(sig["verifier"]).decode())
        except Exception:
            return b""

    import hashlib

    def rekor_uuid(i):
        """The 64-hex leaf hash an id names: a UUID, or an EntryID (16-hex tree
        id + UUID). None for anything else."""
        i = str(i).lower()
        if all(c in "0123456789abcdef" for c in i) and len(i) in (64, 80):
            return i[-64:]
        return None

    out, unauthenticated = [], []
    seen_uuids, seen_index = set(), {}
    for requested in uuids:
        u = rekor_uuid(requested)
        if u is None:
            raise ValueError(f"rekor index/retrieve listed {requested!r}, not a Rekor entry id")
        if u in seen_uuids:
            continue
        seen_uuids.add(u)
        def unreadable(why):
            return ValueError(f"rekor entry {u} could not be read ({why}); the enumeration "
                              f"is incomplete and freshness cannot be decided")
        c, b = _rekor_curl("GET", url + f"/api/v1/log/entries/{requested}")
        if not c.startswith("2"):
            raise unreadable(f"HTTP {c}")
        try:
            resp = json.loads(b)
            if not isinstance(resp, dict) or len(resp) != 1:
                raise ValueError("not exactly one entry in the response")
            key, ent = next(iter(resp.items()))
            li = int(ent["logIndex"])
            log_id = str(ent["logID"])
            body_b64 = ent["body"]
            if not isinstance(body_b64, str):
                raise TypeError("body is not a string")
        except (json.JSONDecodeError, KeyError, StopIteration, ValueError, TypeError,
                AttributeError) as e:
            raise unreadable(f"{type(e).__name__}: {e}")
        # The response must say it is the entry asked for, and the body must
        # BE it: a Rekor UUID is the RFC 6962 leaf hash of the body. The map key
        # is outside the SET and can be relabeled, so it is not enough alone.
        if rekor_uuid(key) != u:
            raise unreadable(f"the log answered with entry {key} for the one requested")
        try:
            body_bytes = base64.b64decode(body_b64, validate=True)
        except (ValueError, TypeError) as e:
            raise unreadable(f"body: {e}")
        if hashlib.sha256(b"\x00" + body_bytes).hexdigest() != u:
            raise unreadable("its body is not the entry its id names: another entry was "
                             "served in its place")
        if seen_index.setdefault(li, u) != u:
            raise unreadable(f"logIndex {li} is claimed by two different entries")
        # Authenticate first, classify second.
        if not _rekor_verify_set(ent, log_key_pem):
            unauthenticated.append(u)
            continue
        try:
            body_json = json.loads(body_bytes)
        except ValueError as e:
            raise unreadable(f"body: {e}")
        if not isinstance(body_json, dict) or body_json.get("kind") != "dsse":
            continue  # another kind of entry under the public anchor: not ours
        spec_ = body_json.get("spec") or {}
        if expected_verifier_der is not None:
            sigs = spec_.get("signatures") or []
            if not any(_verifier_der(s) == expected_verifier_der for s in sigs):
                continue
        fetched_log_id = _rekor_log_id_from_pem(log_key_pem)
        if log_id.strip().lower() != fetched_log_id:
            raise unreadable("entry logID does not match the fetched log key")
        try:
            tree_size = _rekor_verify_inclusion(ent, log_key_pem, fetched_log_id)
        except Exception as e:
            raise unreadable(f"invalid inclusion proof: {e}") from e
        ph = (spec_.get("payloadHash") or {}).get("value")
        if not isinstance(ph, str) or not ph:
            raise unreadable("a dsse entry by this key with no payloadHash")
        out.append((li, ph, log_id, tree_size))
    return out, unauthenticated


def verify_freshness_rekor(bundle_head: dict, spec: str, pinned_log_id: str = None) -> dict:
    """Compare Rekor-index observations; the unauthenticated index cannot prove freshness."""
    import hashlib
    bs = bundle_head["seq"]
    try:
        url = _rekor_url(spec)
        anchor = _rekor_anchor(bundle_head["workload_id"])
        log_key_pem = _rekor_fetch_log_pubkey(url)
        if pinned_log_id:
            fetched_id = _rekor_log_id_from_pem(log_key_pem)
            pin = pinned_log_id.strip().lower()
            if fetched_id != pin:
                return {"ok": False, "status": "wrong_log",
                        "detail": f"the log's public key fingerprint {fetched_id} "
                                  f"does not match the pinned log id {pin}",
                        "bundle_seq": bs}
        verifier_der = _ed25519_spki_der(bundle_head["evidence_pubkey"])
        entries, unauthenticated = _rekor_enumerate(url, anchor, log_key_pem, verifier_der)
    except Exception as e:
        return {"ok": False, "status": "witness_error", "detail": str(e), "bundle_seq": bs}
    if unauthenticated:
        return {"ok": False, "status": "bad_log_signature",
                "detail": f"the transparency log's SET did not verify on entry "
                          f"{unauthenticated[0]} ({len(unauthenticated)} of the workload's "
                          f"entries); freshness cannot be decided",
                "bundle_seq": bs}
    if not entries:
        return {"ok": False, "status": "index_empty_unconfirmed",
                "detail": "Rekor's unauthenticated index returned no head for this workload and "
                          "evidence key; this does not prove that no head was published or that "
                          "the bundle is fresh",
                "bundle_seq": bs}
    bundle_ph = hashlib.sha256(_rekor_head_statement_bytes(bundle_head)).hexdigest()
    top = max(entries, key=lambda e: e[0])
    if pinned_log_id and top[2].strip().lower() != pinned_log_id.strip().lower():
        return {"ok": False, "status": "wrong_log",
                "detail": f"entries from log {top[2]} but pinned {pinned_log_id}", "bundle_seq": bs}
    pin_note = ("" if pinned_log_id else
                " (log key not pinned; SET key is TOFU, and index completeness remains unproven)")
    if top[1] == bundle_ph:
        return {"ok": False, "status": "index_head_match_unconfirmed",
                "detail": f"bundle head is included in a Rekor-signed checkpoint "
                          f"(logIndex {top[0]}, treeSize {top[3]}); the unauthenticated "
                          f"search index still cannot prove freshness or completeness{pin_note}",
                "bundle_seq": bs}
    if any(e[1] == bundle_ph for e in entries):
        return {"ok": False, "status": "index_reports_newer_unconfirmed",
                "detail": f"Rekor's unauthenticated index returned a later head included in a "
                          f"signed checkpoint (logIndex {top[0]}, treeSize {top[3]}); this "
                          f"does not prove the index returned every head",
                "bundle_seq": bs}
    return {"ok": False, "status": "index_miss_unconfirmed",
            "detail": "this bundle head was absent from Rekor's unauthenticated index response; "
                      "this does not prove non-inclusion",
            "bundle_seq": bs}

def run(bundle: Path, pinned_root: str, expected_head=None,
        witness: str = None, witness_pubkey: str = None, public_witness: bool = False,
        witness_namespace: str = None) -> dict:
    # manifest & registry deserialize into Rust structs, which reject duplicate
    # fields -> parse strictly here too.
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"), object_pairs_hook=_no_dupes)
    if manifest.get("bundle_version") != "1":
        raise ValueError(f"unsupported bundle_version {manifest.get('bundle_version')!r}")
    registry = json.loads((bundle / manifest["registry"]).read_text(encoding="utf-8"), object_pairs_hook=_no_dupes)
    permit_yaml = (bundle / manifest["permit"]).read_text(encoding="utf-8")
    # Rust str::lines() splits on '\n' and strips a trailing '\r' — match it
    # (do NOT use splitlines(), which also breaks on VT/FF/NEL/…).
    raw = (bundle / manifest["evidence"]).read_text(encoding="utf-8")
    raw_lines = [ln[:-1] if ln.endswith("\r") else ln for ln in raw.split("\n") if ln.strip()]
    entries = [json.loads(ln) for ln in raw_lines]
    # each entry deserializes into the EvidenceEntry struct -> duplicate top-level
    # fields are rejected by Rust; surface them as chain errors.
    dup_errors = [f"entry {i + 1}: duplicate top-level key"
                  for i, ln in enumerate(raw_lines) if _top_level_dup(ln)]

    reg_payload = registry.get("payload", {})
    permit_errors, permit_digest, permit_model = verify_permit(permit_yaml, reg_payload)
    checks = {
        "registry": verify_registry(registry, pinned_root),
        "permit": permit_errors,
        "chain": verify_chain(entries, registry_authorizer(reg_payload)) + dup_errors,
        "head_checkpoint": verify_head_checkpoint(entries, expected_head),
        "cross_anchor": verify_cross_anchor(bundle, manifest, permit_digest, permit_model, entries),
    }
    ok = all(not v for v in checks.values())
    positions = assess_positions(entries, not checks["chain"])
    result = {
        "overall_ok": ok,
        "verifier": "independent-python",
        "entries": len(entries),
        "permit_digest": permit_digest,
        "positions_bound": positions["positions_bound"],
        "unbound_seqs": positions["unbound_seqs"],
        "integrity": positions["integrity"],
        # What a pass established about the chain. The head checkpoint and the
        # witness below do not enter it: they anchor the head, not the
        # positions of the entries before it.
        "proves": f"{positions['text']} AND signer authorization at entry time",
        "checks": {k: {"ok": not v, "errors": v} for k, v in checks.items()},
    }
    if witness:
        last = entries[-1]
        wl = next((e["payload"].get("permit_digest") for e in entries
                   if e.get("evidence_type") == "ai_inference"), "")
        bundle_head = {
            "workload_id": wl or "",
            "seq": last.get("seq"),
            "merkle_root": last.get("payload", {}).get("merkle_root", ""),
            "head_hash": last.get("blake3_signature", ""),
            "evidence_pubkey": last.get("ed25519_pubkey", ""),
            "timestamp": last.get("timestamp", ""),
        }
        fr = verify_freshness(bundle_head, witness, witness_pubkey or "", public_witness,
                              witness_namespace)
        result["freshness"] = fr
        result["overall_ok"] = ok and fr["ok"]
    return result


def read_log(log: Path):
    """Read a JSONL evidence log the way Rust does. `str::lines()` splits on
    '\n' and strips a trailing '\r' — `splitlines()` would also break on
    VT/FF/NEL and read entries the canonical implementation never sees."""
    raw = log.read_text(encoding="utf-8")
    raw_lines = [ln[:-1] if ln.endswith("\r") else ln for ln in raw.split("\n") if ln.strip()]
    entries = [json.loads(ln, object_pairs_hook=_no_dupes) for ln in raw_lines]
    dup_errors = [f"entry {i + 1}: duplicate top-level key"
                  for i, ln in enumerate(raw_lines) if _top_level_dup(ln)]
    return entries, dup_errors


def run_chain(log: Path, expected_pubkey=None, trust_anchor=None,
              key_registry=None, expected_head=None, allow_unpinned=False) -> dict:
    """Verify a bare litatoli evidence log — no manifest, no permit, no bundle.

    This is what `litatoli verify-chain` does, in this second implementation:
    the checks of FORMAT.md §1-§4, and the two-axis result §8 requires."""
    entries, dup_errors = read_log(log)

    checks = {}
    positions = assess_positions(entries, True)
    integrity = positions["text"]
    if trust_anchor is not None:
        registry = json.loads(Path(key_registry).read_text(encoding="utf-8"),
                              object_pairs_hook=_no_dupes)
        checks["registry"] = verify_registry(registry, trust_anchor)
        authorize = registry_authorizer(registry.get("payload", {}))
        trust_mode = "registry"
        identity = f"{integrity} AND signer authorization at entry time"
    elif expected_pubkey is not None:
        authorize = pinned_leaf_authorizer(expected_pubkey)
        trust_mode = "pinned-leaf"
        identity = f"{integrity} AND signer identity"
    else:
        authorize = unpinned_authorizer()
        trust_mode = "unpinned"
        identity = f"{integrity} ONLY — signer identity NOT established"

    chain_errors = verify_chain(entries, authorize) + dup_errors
    # Outside registry mode the signer must be SINGULAR: a key switch mid-log is
    # what a forger who cannot recover the original key produces, and unpinned
    # mode would otherwise accept it entry by entry. Registry mode allows
    # several keys on purpose — that is what rotation is.
    if trust_mode != "registry":
        distinct = {str(e.get("ed25519_pubkey", "")).strip().lower()
                    for e in entries if e.get("ed25519_pubkey")}
        if len(distinct) > 1:
            chain_errors.append(
                f"log is signed under {len(distinct)} distinct ed25519 public keys; the signer "
                f"identity must be singular (a key switch mid-log indicates forgery). Use "
                f"--trust-anchor/--key-registry for legitimate key rotation.")
    checks["chain"] = chain_errors
    if expected_head is not None:
        checks["head"] = verify_chain_head(entries, expected_head)
    if expected_head is not None and not checks["head"] and not chain_errors:
        proves = f"{identity}, AND that no entry was removed from the end (head pinned)"
    else:
        proves = (f"{identity} — for the entries PRESENT. Does NOT prove the log is "
                  f"complete: entries cut from the end leave a chain that still passes. "
                  f"Pass --expected-head to exclude that.")

    ok = all(not v for v in checks.values())
    return {
        "overall_ok": ok,
        "verifier": "independent-python",
        "entries": len(entries),
        "trust_mode": trust_mode,
        "head": str(entries[-1].get("blake3_signature", "")) if entries else "",
        # Both axes of FORMAT.md §8, in the result. `overall_ok` is the same
        # `true` whether a key was pinned or not, and a reader takes it as
        # "verified" either way.
        "proves": proves,
        # The third axis (FORMAT.md §8): is every entry in its place?
        "positions_bound": ok and positions["positions_bound"],
        "unbound_seqs": positions["unbound_seqs"],
        "integrity": positions["integrity"],
        "checks": {k: {"ok": not v, "errors": v} for k, v in checks.items()},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bundle", type=Path, nargs="?",
                    help="bundle directory (manifest.json inside) — bundle mode")
    ap.add_argument("--root", default=None,
                    help="bundle mode: pinned root public key (hex, out-of-band)")
    ap.add_argument("--witness", default=None,
                    help="freshness backend: file:<path>, http(s)://<url>, or rekor:[url]")
    ap.add_argument("--public-witness", action="store_true",
                    help="the http(s) witness is public and takes no credential; otherwise "
                         "LITATOLI_WITNESS_TOKEN (or _FILE) is sent as a bearer token. With it, no token is sent even when one is set")
    ap.add_argument("--witness-namespace", default=None,
                    help="the namespace the witness must have recorded the head in (the "
                         "producer's tenant id on the managed witness), out of band; a "
                         "receipt is refused without it or from another namespace")
    ap.add_argument("--witness-pubkey", default=None,
                    help="pinned key (hex): witness Ed25519 pubkey (http(s) — required) or, "
                         "for rekor:, the log's key fingerprint / logID (recommended; "
                         "unpinned trusts the queried endpoint). Not usable with file: "
                         "(no witness signature to check — fails closed)")
    ap.add_argument("--expect-head", default=None,
                    help="bundle mode: expected merkle_root of the terminal checkpoint;\n"
                         "pinning it closes rollback/truncation")
    ap.add_argument("--chain", type=Path, default=None,
                    help="chain mode: a bare litatoli evidence log (JSONL) to verify")
    ap.add_argument("--expected-pubkey", default=None,
                    help="chain mode: the pinned evidence Ed25519 public key (hex). "
                         "Every entry must embed exactly this key")
    ap.add_argument("--trust-anchor", default=None,
                    help="chain mode: pinned ROOT public key instead of a leaf key; "
                         "requires --key-registry")
    ap.add_argument("--key-registry", type=Path, default=None,
                    help="chain mode: signed key registry, used with --trust-anchor")
    ap.add_argument("--expected-head", default=None,
                    help="chain mode: the last entry's blake3_signature, recorded when "
                         "the log was closed. The only way to detect entries cut from "
                         "the END (FORMAT.md §1)")
    ap.add_argument("--allow-unpinned", action="store_true",
                    help="chain mode: verify with NO trust anchor — self-consistency "
                         "only. Required to run without a pin; otherwise this fails closed")
    args = ap.parse_args()

    # Two modes, one argument each. Naming both is a contradiction, not a
    # default to resolve quietly.
    if (args.chain is None) == (args.bundle is None):
        print(json.dumps({"overall_ok": False,
                          "error": "pass exactly one of <bundle_dir> (bundle mode) "
                                   "or --chain <log.jsonl> (chain mode)"}))
        return 2

    try:
        if args.chain is not None:
            pins = [args.expected_pubkey is not None,
                    args.trust_anchor is not None,
                    args.allow_unpinned]
            if sum(pins) != 1:
                # Fail closed, like `litatoli verify-chain`: a log signed end to
                # end by one attacker's key is perfectly self-consistent, so the
                # absence of a pin must be a decision somebody typed.
                print(json.dumps({"overall_ok": False,
                                  "error": "chain mode needs exactly one trust anchor: "
                                           "--expected-pubkey, or --trust-anchor with "
                                           "--key-registry, or an explicit --allow-unpinned"}))
                return 2
            if (args.trust_anchor is not None) != (args.key_registry is not None):
                print(json.dumps({"overall_ok": False,
                                  "error": "--trust-anchor and --key-registry go together"}))
                return 2
            report = run_chain(args.chain, args.expected_pubkey, args.trust_anchor,
                               args.key_registry, args.expected_head, args.allow_unpinned)
            # The caveat travels with the result, on stderr, where the person
            # watching the terminal is the one who can still go and pin.
            if report["overall_ok"] and args.expected_head is None:
                print("WARNING: no --expected-head. Entries removed from the END of this log "
                      "cannot be detected — the remainder stays correctly ordered and "
                      "correctly signed.", file=sys.stderr)
            if report["overall_ok"] and report["trust_mode"] == "unpinned":
                print("WARNING: verified WITHOUT a trust anchor. This proves the log is "
                      "self-consistent, not who signed it.", file=sys.stderr)
        else:
            if args.root is None:
                print(json.dumps({"overall_ok": False,
                                  "error": "bundle mode needs --root (the pinned root "
                                           "public key, out of band)"}))
                return 2
            report = run(args.bundle, args.root, args.expect_head, args.witness,
                         args.witness_pubkey, args.public_witness,
                         args.witness_namespace)
    except (OSError, json.JSONDecodeError, KeyError, ValueError, TypeError,
            yaml.YAMLError) as e:
        print(json.dumps({"overall_ok": False, "error": f"{type(e).__name__}: {e}"}))
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

//! What canonicalisation must guarantee, stated as tests.
//!
//! `canon` decides the exact bytes a permit signature covers. Every security
//! property of the signature rests on it: if two documents that mean different
//! things canonicalise alike, one signature covers both; if two documents that
//! mean the same thing canonicalise differently, a valid permit fails to verify
//! after a harmless reformat.
//!
//! The module carried two tests — comments are ignored, anchors are refused —
//! and neither states the properties the doc comments claim. These do.

use pimatika_core::canon::{canonicalize, canonicalize_for_signing, compute_digest};

// ── The point of canonicalising at all ──────────────────────────────────────

#[test]
fn key_order_does_not_change_the_digest() {
    // Two YAML documents that a human reads as identical must sign identically,
    // or re-serialising a permit with a different library invalidates it.
    let a = "beta: 2\nalpha: 1\ngamma: 3\n";
    let b = "gamma: 3\nalpha: 1\nbeta: 2\n";
    assert_eq!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

#[test]
fn nested_maps_are_ordered_too() {
    // Ordering only the top level would leave the digest sensitive to the
    // shape of everything below it — which is where a permit keeps its contracts.
    let a = "outer:\n  z: 1\n  a: 2\ntop: x\n";
    let b = "top: x\nouter:\n  a: 2\n  z: 1\n";
    assert_eq!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

#[test]
fn indentation_and_blank_lines_do_not_change_the_digest() {
    let a = "root:\n  child: value\n";
    let b = "\nroot:\n\n  child: value\n\n";
    assert_eq!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

#[test]
fn a_changed_value_changes_the_digest() {
    // The guard on every test above: they would all pass against a function
    // that returned a constant.
    let a = "target: https://api.example.com\n";
    let b = "target: https://api.attacker.test\n";
    assert_ne!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

#[test]
fn the_digest_names_its_algorithm() {
    let d = compute_digest("k: v\n").unwrap();
    assert!(
        d.starts_with("blake3:"),
        "digest must say what made it: {d}"
    );
    let hex = &d["blake3:".len()..];
    assert_eq!(hex.len(), 64, "BLAKE3 is 32 bytes: {d}");
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {d}");
}

// ── Comment stripping must not reach inside quotes ──────────────────────────

#[test]
fn a_hash_inside_a_quoted_value_is_not_a_comment() {
    // `#` is legal in a URL fragment and in a purpose string. Stripping it
    // would silently truncate a usage contract's target, and the permit would
    // then authorise a different destination than the one a human approved.
    let kept = canonicalize("target: \"https://api.example.com/v1#anchor\"\n").unwrap();
    let text = String::from_utf8(kept).unwrap();
    assert!(
        text.contains("#anchor"),
        "the fragment was eaten by the comment stripper: {text}"
    );
}

#[test]
fn a_hash_inside_single_quotes_survives_too() {
    let kept = canonicalize("purpose: 'report #42'\n").unwrap();
    let text = String::from_utf8(kept).unwrap();
    assert!(
        text.contains("#42"),
        "single-quoted hash was stripped: {text}"
    );
}

#[test]
fn a_trailing_comment_after_a_quoted_value_is_still_removed() {
    // The other half of the same rule: quotes protect their contents, not the
    // rest of the line.
    let a = "purpose: 'report #42'\n";
    let b = "purpose: 'report #42'   # written by hand\n";
    assert_eq!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

// ── Anchors: refused, but only where they are anchors ───────────────────────

#[test]
fn an_alias_is_refused() {
    // YAML aliases let one document expand into another at parse time. A permit
    // whose meaning depends on expansion is a permit whose signature covers text
    // that is not what the enforcer sees.
    assert!(canonicalize("a: &x 1\nb: *x\n").is_err());
}

#[test]
fn a_merge_key_is_refused() {
    assert!(canonicalize("base: &b\n  k: 1\nderived:\n  <<: *b\n").is_err());
}

#[test]
fn an_ampersand_inside_a_quoted_value_is_not_an_anchor() {
    // A query string carries `&`. Refusing it would make perfectly ordinary
    // targets unexpressible, and the refusal would look like a security rule.
    let ok = canonicalize("target: \"https://api.example.com/?a=1&b=2\"\n");
    assert!(
        ok.is_ok(),
        "a query separator was read as an anchor: {ok:?}"
    );
}

#[test]
fn a_star_inside_a_quoted_value_is_not_an_alias() {
    // Host patterns use `*`.
    let ok = canonicalize("host: \"*.example.com\"\n");
    assert!(ok.is_ok(), "a host wildcard was read as an alias: {ok:?}");
}

// ── Unicode: one meaning, one canonical form ────────────────────────────────

#[test]
fn two_unicode_spellings_of_one_key_canonicalise_alike() {
    // "é" composed (U+00E9) and decomposed (U+0065 U+0301) look identical on
    // screen. Without NFC they would be two different keys, so a permit could
    // carry two `purpose` fields where a reviewer sees one.
    let composed = "caf\u{00e9}: 1\n";
    let decomposed = "cafe\u{0301}: 1\n";
    assert_eq!(
        compute_digest(composed).unwrap(),
        compute_digest(decomposed).unwrap(),
        "NFC normalisation is what stops a key from having two spellings"
    );
}

// ── What the signature actually covers ──────────────────────────────────────

fn permit_with(signature: &str, digest: &str, pubkey: &str) -> String {
    format!(
        "policy_identity:\n  \
           signer: build-farm\n  \
           signature: \"{signature}\"\n  \
           permit_digest: \"{digest}\"\n  \
           ed25519_pubkey: \"{pubkey}\"\n  \
           ed25519_signature: \"deadbeef\"\n\
         intent_profile:\n  \
           usage_contracts: []\n"
    )
}

#[test]
fn the_signature_is_not_part_of_what_it_signs() {
    // Otherwise signing would be impossible: the value would have to be known
    // before it is computed.
    let a = permit_with("aaaa", "blake3:1111", "PUBKEY");
    let b = permit_with("bbbb", "blake3:2222", "PUBKEY");
    assert_eq!(
        canonicalize_for_signing(&a).unwrap(),
        canonicalize_for_signing(&b).unwrap(),
        "changing a signature changed the bytes it is computed over"
    );
}

#[test]
fn the_public_key_is_part_of_what_is_signed() {
    // This is the property the doc comment claims: "a signature cannot be
    // re-bound to a different key without re-signing". If the pubkey were
    // zeroed like the signature, an attacker could swap in their own key and
    // the old signature would still verify against it.
    let mine = permit_with("aaaa", "blake3:1111", "THE_BUILD_FARM_KEY");
    let theirs = permit_with("aaaa", "blake3:1111", "AN_ATTACKERS_KEY");
    assert_ne!(
        canonicalize_for_signing(&mine).unwrap(),
        canonicalize_for_signing(&theirs).unwrap(),
        "the signed bytes did not depend on the key — a signature could be \
         re-bound to another key without re-signing"
    );
}

#[test]
fn signing_input_still_covers_the_rest_of_the_document() {
    // Zeroing the signature fields must not zero anything else: the contracts
    // are the part that matters.
    let empty = permit_with("aaaa", "blake3:1111", "K");
    let filled = empty.replace(
        "usage_contracts: []",
        "usage_contracts:\n    - target: https://api.example.com",
    );
    assert_ne!(
        canonicalize_for_signing(&empty).unwrap(),
        canonicalize_for_signing(&filled).unwrap(),
        "adding a usage contract did not change the signed bytes"
    );
}

#[test]
fn signing_input_rejects_anchors_like_the_plain_path_does() {
    // Two entry points, one rule. A document refused by `canonicalize` but
    // accepted by `canonicalize_for_signing` could be signed and never load.
    let anchored = "policy_identity: &p\n  signer: x\nother: *p\n";
    assert!(canonicalize(anchored).is_err());
    assert!(canonicalize_for_signing(anchored).is_err());
}

// ── Comments are the parser's business, not the text's ─────────────────────

#[test]
fn a_comment_like_line_inside_a_block_scalar_is_signed_content() {
    // Literal and folded: in both, `# …` is part of the string.
    for style in ["|", ">"] {
        let a = format!("purpose: {style}\n  fetch data\n  # only public\n");
        let b = format!("purpose: {style}\n  fetch data\n  # everything\n");
        assert_ne!(
            compute_digest(&a).unwrap(),
            compute_digest(&b).unwrap(),
            "{style}: content inside the scalar was not signed"
        );
    }
}

#[test]
fn real_comments_still_do_not_change_the_digest() {
    let a = "purpose: |\n  fetch data\nkind: x\n";
    let b = "# header\npurpose: |\n  fetch data\n# between\nkind: x  # trailing\n";
    assert_eq!(compute_digest(a).unwrap(), compute_digest(b).unwrap());
}

#[test]
fn anchors_are_refused_where_the_grammar_has_them_and_only_there() {
    assert!(canonicalize("a: &x 1\nb: *x\n").is_err());
    assert!(canonicalize("seq: &s\n  - 1\n").is_err());
    assert!(canonicalize("text: |\n  & and * are just characters here\n").is_ok());
    let _ = canonicalize_for_signing("k: v\n").unwrap();
}

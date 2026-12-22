use crate::types::PimatikaError;
use unicode_normalization::UnicodeNormalization;

/// Refuse anchors, aliases and tags, as the YAML parser itself sees them.
///
/// Reads the event stream of libyaml — the same parser `serde_yaml` runs — so
/// "is this an anchor" is answered by the grammar and not by a character scan.
/// The scan it replaces could not tell a `&` that opens an anchor from one
/// inside a block scalar, and the textual comment-stripping beside it removed
/// `# …` lines from INSIDE literal and folded scalars: content could then be
/// edited there without changing the signed bytes, while the runtime read the
/// edited value (found 2026-10-14).
///
/// **Tags too** (`!foo 64`, `!!str 64`). One was not refused: `serde_yaml`
/// turned `a: !foo 1` into `{"a": {"!foo": 1}}`, so the signed value was not
/// the one its reader saw — a number became an object. And the independent
/// verifier (`tools/verify_bundle.py`, PyYAML's `SafeLoader`) refuses an
/// unknown tag outright, so a permit this signed could not be checked by the
/// other side. A permit has no use for one: every value is a plain scalar,
/// a list or a map.
fn reject_anchors_and_tags(yaml: &str) -> Result<(), PimatikaError> {
    use std::mem::MaybeUninit;
    use unsafe_libyaml as unsafe_sys;

    let refuse = |what: &str| {
        Err(PimatikaError::CanonError(match what {
            "a tag" => "YAML tags forbidden: a value carries a tag (`!…`); \
                        write it plainly — a permit's values are plain scalars, \
                        lists or maps"
                .to_string(),
            _ => format!("YAML anchors/aliases forbidden: {what}"),
        }))
    };
    // SAFETY: the parser is initialised before use and deleted on every exit;
    // each event is read once and deleted; the input slice outlives the
    // parser, which only reads it.
    unsafe {
        let mut parser = MaybeUninit::<unsafe_sys::yaml_parser_t>::uninit();
        if unsafe_sys::yaml_parser_initialize(parser.as_mut_ptr()).fail {
            return Err(PimatikaError::CanonError("yaml parser init failed".into()));
        }
        let parser = parser.as_mut_ptr();
        unsafe_sys::yaml_parser_set_input_string(parser, yaml.as_ptr(), yaml.len() as _);
        let outcome = loop {
            let mut event = MaybeUninit::<unsafe_sys::yaml_event_t>::uninit();
            if unsafe_sys::yaml_parser_parse(parser, event.as_mut_ptr()).fail {
                break Err(PimatikaError::CanonError(
                    "yaml parse: malformed document".into(),
                ));
            }
            let ev = event.assume_init_ref();
            let kind = ev.type_;
            let anchored = match kind {
                unsafe_sys::YAML_ALIAS_EVENT => Some("an alias"),
                unsafe_sys::YAML_SCALAR_EVENT if !ev.data.scalar.anchor.is_null() => {
                    Some("an anchor")
                }
                unsafe_sys::YAML_SEQUENCE_START_EVENT
                    if !ev.data.sequence_start.anchor.is_null() =>
                {
                    Some("an anchor")
                }
                unsafe_sys::YAML_MAPPING_START_EVENT if !ev.data.mapping_start.anchor.is_null() => {
                    Some("an anchor")
                }
                // libyaml leaves `tag` null unless the text spells one out.
                unsafe_sys::YAML_SCALAR_EVENT if !ev.data.scalar.tag.is_null() => Some("a tag"),
                unsafe_sys::YAML_SEQUENCE_START_EVENT if !ev.data.sequence_start.tag.is_null() => {
                    Some("a tag")
                }
                unsafe_sys::YAML_MAPPING_START_EVENT if !ev.data.mapping_start.tag.is_null() => {
                    Some("a tag")
                }
                _ => None,
            };
            unsafe_sys::yaml_event_delete(event.as_mut_ptr());
            if let Some(what) = anchored {
                break refuse(what);
            }
            if kind == unsafe_sys::YAML_STREAM_END_EVENT {
                break Ok(());
            }
        };
        unsafe_sys::yaml_parser_delete(parser);
        outcome
    }
}

/// Refuse a literal TAB outside quotes: libyaml/serde_yaml accept it as a
/// separator but a strict YAML scanner (e.g. PyYAML, used by the independent
/// verifier) rejects it — forbid it so neither side ever signs a permit the other
/// cannot parse. Use spaces.
fn reject_tabs(yaml: &str) -> Result<(), PimatikaError> {
    let mut in_single = false;
    let mut in_double = false;
    for ch in yaml.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '\n' => {
                // A quote does not run past the end of a plain line.
                in_single = false;
                in_double = false;
            }
            '\t' if !in_single && !in_double => {
                return Err(PimatikaError::CanonError(
                    "literal tab outside quotes is forbidden in a permit (use spaces)".to_string(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse a permit into the one value everything else is derived from: the
/// signed bytes AND the runtime fields. Comments are dropped by the parser —
/// never by editing the text — so a `#` inside a literal or folded scalar stays
/// content, and a change to it changes the signed bytes.
pub fn parse_value(yaml_text: &str) -> Result<serde_json::Value, PimatikaError> {
    reject_tabs(yaml_text)?;
    reject_anchors_and_tags(yaml_text)?;
    let value = yaml_to_json(yaml_text)
        .map_err(|e| PimatikaError::CanonError(format!("yaml parse: {e}")))?;
    normalize(value)
}

/// YAML text as a JSON value, refusing a duplicate key.
///
/// Through serde_yaml's own Value, which refuses one. Straight into
/// serde_json's, the last occurrence won in silence: a contract read as
/// `max_payload_kb: 64` by its reviewer was signed and enforced with the
/// 999999 written below it. Every parse of a permit goes through here.
pub fn yaml_to_json(yaml_text: &str) -> Result<serde_json::Value, String> {
    let yaml: serde_yaml::Value = serde_yaml::from_str(yaml_text).map_err(|e| e.to_string())?;
    serde_json::to_value(yaml).map_err(|e| e.to_string())
}

/// Canonical bytes of an already-parsed (and normalised) value.
pub fn canonical_bytes(value: &serde_json::Value) -> Result<Vec<u8>, PimatikaError> {
    serde_json::to_vec(value).map_err(|e| PimatikaError::CanonError(format!("serialize: {e}")))
}

/// The value with its signature fields zeroed — what both signatures cover.
///
/// `ed25519_signature` is zeroed **only when the key is present** so that
/// MAC-only permits signed before the dual-signature scheme keep byte-identical
/// canonical output. `ed25519_pubkey` is deliberately NOT zeroed: the public
/// key is part of the signed content, so a signature cannot be re-bound to a
/// different key without re-signing.
pub fn signing_view(value: &serde_json::Value) -> serde_json::Value {
    let mut value = value.clone();
    if let Some(pi) = value
        .as_object_mut()
        .and_then(|obj| obj.get_mut("policy_identity"))
        .and_then(|v| v.as_object_mut())
    {
        pi.insert(
            "signature".to_string(),
            serde_json::Value::String(String::new()),
        );
        pi.insert(
            "permit_digest".to_string(),
            serde_json::Value::String(String::new()),
        );
        if pi.contains_key("ed25519_signature") {
            pi.insert(
                "ed25519_signature".to_string(),
                serde_json::Value::String(String::new()),
            );
        }
    }
    value
}

fn nfc(s: &str) -> String {
    s.nfc().collect()
}

fn normalize(value: serde_json::Value) -> Result<serde_json::Value, PimatikaError> {
    use serde_json::Value;
    match value {
        // Keep null distinct from the empty string so the canonical form is
        // injective (a signature over `field: null` must not verify `field: ""`).
        Value::Null => Ok(Value::Null),
        Value::Bool(b) => Ok(Value::Bool(b)),
        Value::Number(n) => {
            if n.is_f64() {
                Err(PimatikaError::CanonError("float forbidden".into()))
            } else {
                Ok(Value::Number(n))
            }
        }
        Value::String(s) => Ok(Value::String(nfc(&s))),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                out.push(normalize(v)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> =
                map.into_iter().map(|(k, v)| (nfc(&k), v)).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            // Two keys the parser saw as different can be one key after NFC
            // ("e\u{301}" and "é"); keeping either would sign what nobody read.
            if let Some(w) = entries.windows(2).find(|w| w[0].0 == w[1].0) {
                return Err(PimatikaError::CanonError(format!(
                    "duplicate key after NFC normalisation: {:?}",
                    w[0].0
                )));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k, normalize(v)?);
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn canonicalize(yaml_text: &str) -> Result<Vec<u8>, PimatikaError> {
    canonical_bytes(&parse_value(yaml_text)?)
}

pub fn compute_digest(yaml_text: &str) -> Result<String, PimatikaError> {
    let bytes = canonicalize(yaml_text)?;
    let hex = blake3::hash(&bytes).to_hex().to_string();
    Ok(format!("blake3:{}", hex))
}

/// Canonicalize a permit document after zeroing the signature fields so that the
/// signatures are computed over content that does not include themselves. This
/// is the canonical input for both signing and verification.
pub fn canonicalize_for_signing(yaml_text: &str) -> Result<Vec<u8>, PimatikaError> {
    canonical_bytes(&signing_view(&parse_value(yaml_text)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_do_not_affect_canonical_output() {
        let a = "foo: bar\nbaz: 1\n";
        let b = "# comment line\nfoo: bar  # inline\nbaz: 1\n";
        assert_eq!(canonicalize(a).unwrap(), canonicalize(b).unwrap());
    }

    #[test]
    fn anchors_rejected() {
        let y = "foo: &x 1\nbar: *x\n";
        assert!(canonicalize(y).is_err());
        assert!(canonicalize("a: &m {x: 1}\n").is_err());
        assert!(canonicalize("a: &s [1]\n").is_err());
    }

    #[test]
    fn a_hash_inside_a_block_scalar_is_content_not_a_comment() {
        let literal = "note: |\n  line one\n  # not a comment\n";
        let edited = "note: |\n  line one\n  # NOT A COMMENT\n";
        assert_ne!(
            canonicalize(literal).unwrap(),
            canonicalize(edited).unwrap()
        );
        let v = parse_value(literal).unwrap();
        assert_eq!(v["note"], "line one\n# not a comment\n");
    }

    #[test]
    fn an_ampersand_inside_a_scalar_is_not_an_anchor() {
        assert!(canonicalize("q: |\n  a & b\n  *star\n").is_ok());
        assert!(canonicalize("q: 'R&D'\n").is_ok());
    }
}

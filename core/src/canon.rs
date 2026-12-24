use crate::types::PimatikaError;
use saphyr_parser::{Event, Parser, ScalarStyle};
use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;

// ── Reading YAML ────────────────────────────────────────────────────────────
//
// A permit is read by `saphyr-parser` (pure Rust, YAML 1.2) into a tree whose
// scalars are resolved HERE, by the rules `serde_yaml` 0.9 applied when it was
// the parser (until 0.1.1). Those rules decide what a signature covers, so they
// are spelled out below rather than left to a library default, and
// `tests/fixtures/yaml_reading.json` (checked by `core/tests/yaml_reading.rs`)
// holds the answers the old parser gave:
//
// * only a PLAIN scalar is resolved; a quoted or block scalar is a string;
// * null: empty, `~`, `null`, `Null`, `NULL`;
// * booleans: `true`/`True`/`TRUE`, `false`/`False`/`FALSE` — never YAML 1.1's
//   `yes`/`no`/`on`/`off`/`y`/`n`, which stay strings;
// * integers: decimal, `0x`, `0o`, `0b` (with an optional sign) in the 64-bit
//   range; a leading zero (`0755`) is a STRING, not octal; beyond 64 bits an
//   integer is refused;
// * floats (`1.5`, `1e3`, `.inf`, `.nan`) are read as floats; the canonical
//   form then refuses a finite one, and `.inf`/`.nan` become JSON null — as
//   before, and as the independent verifier (`tools/verify_bundle.py`) reads
//   them; a numeric literal too large for f64 (`1e309`) is a string;
// * timestamps are strings; an empty stream is null;
// * anchors, aliases and tags are refused; so are a second document, nesting
//   deeper than 128, and a duplicate key.
//
// Where saphyr (YAML 1.2) and libyaml (YAML 1.1, under serde_yaml) parse the
// same text differently, the text is refused — never read a third way. The
// cases, each found by a differential run against the old reader, are in the
// checks below (`refuse_characters`, `check_directives`, `check_flow_plain`,
// `check_block_scalar`, `check_implicit_key`, `check_line_starts`). saphyr is
// also stricter than libyaml in places (a comment glued to a quoted scalar, an
// under-indented continuation line): those texts are refused too.

/// The deepest nesting of lists and maps a document may have: the limit
/// serde_yaml 0.9 enforced (`recursion limit exceeded` at the 129th level).
const MAX_DEPTH: usize = 128;

/// A YAML node as read, before it becomes JSON. The shape of serde_yaml 0.9's
/// `Value`, without its tagged variant: a tag is refused.
#[derive(Debug, Clone)]
enum Node {
    Null,
    Bool(bool),
    PosInt(u64),
    /// Strictly negative: a non-negative integer is always `PosInt`.
    NegInt(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

enum ReadError {
    /// Refused by the permit rules (anchor, alias, tag): reported as is.
    Refused(String),
    /// Malformed, or outside what a permit can hold.
    Parse(String),
}

impl ReadError {
    fn message(self) -> String {
        match self {
            ReadError::Refused(m) | ReadError::Parse(m) => m,
        }
    }
}

fn refuse_anchor(what: &str) -> ReadError {
    ReadError::Refused(format!("YAML anchors/aliases forbidden: {what}"))
}

/// Anchors and aliases: one value written once and read in several places is
/// not what a reviewer reads line by line. Tags (`!foo 64`, `!!str 64`):
/// `serde_yaml` turned `a: !foo 1` into `{"a": {"!foo": 1}}`, so the signed
/// value was not the one its reader saw, and the independent verifier
/// (PyYAML's `SafeLoader`) refuses an unknown tag outright. A permit has no
/// use for either: every value is a plain scalar, a list or a map. Both are
/// answered by the parser's own events, never by a character scan — a scan
/// cannot tell a `&` that opens an anchor from one inside a block scalar.
fn refuse_tag() -> ReadError {
    ReadError::Refused(
        "YAML tags forbidden: a value carries a tag (`!…`); write it plainly — \
         a permit's values are plain scalars, lists or maps"
            .to_string(),
    )
}

// Scalar resolution — the rules of serde_yaml 0.9.34 (`de.rs`, MIT OR
// Apache-2.0, David Tolnay), kept function for function so they can be read
// against it.

fn parse_null(scalar: &str) -> bool {
    matches!(scalar, "null" | "Null" | "NULL" | "~")
}

fn parse_bool(scalar: &str) -> Option<bool> {
    match scalar {
        "true" | "True" | "TRUE" => Some(true),
        "false" | "False" | "FALSE" => Some(false),
        _ => None,
    }
}

/// Leading zero(s) followed by digits is a string (YAML 1.2): `0755`, `-007`.
fn digits_but_not_number(scalar: &str) -> bool {
    let scalar = scalar.strip_prefix(['-', '+']).unwrap_or(scalar);
    scalar.len() > 1 && scalar.starts_with('0') && scalar[1..].bytes().all(|b| b.is_ascii_digit())
}

fn parse_unsigned_int<T>(
    scalar: &str,
    from_str_radix: fn(&str, u32) -> Result<T, std::num::ParseIntError>,
) -> Option<T> {
    let unpositive = scalar.strip_prefix('+').unwrap_or(scalar);
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(rest) = unpositive.strip_prefix(prefix) {
            if rest.starts_with(['+', '-']) {
                return None;
            }
            if let Ok(int) = from_str_radix(rest, radix) {
                return Some(int);
            }
        }
    }
    if unpositive.starts_with(['+', '-']) {
        return None;
    }
    if digits_but_not_number(scalar) {
        return None;
    }
    from_str_radix(unpositive, 10).ok()
}

fn parse_negative_int<T>(
    scalar: &str,
    from_str_radix: fn(&str, u32) -> Result<T, std::num::ParseIntError>,
) -> Option<T> {
    for (prefix, radix) in [("-0x", 16), ("-0o", 8), ("-0b", 2)] {
        if let Some(rest) = scalar.strip_prefix(prefix) {
            if let Ok(int) = from_str_radix(&format!("-{rest}"), radix) {
                return Some(int);
            }
        }
    }
    if digits_but_not_number(scalar) {
        return None;
    }
    from_str_radix(scalar, 10).ok()
}

fn parse_f64(scalar: &str) -> Option<f64> {
    let unpositive = if let Some(unpositive) = scalar.strip_prefix('+') {
        if unpositive.starts_with(['+', '-']) {
            return None;
        }
        unpositive
    } else {
        scalar
    };
    if let ".inf" | ".Inf" | ".INF" = unpositive {
        return Some(f64::INFINITY);
    }
    if let "-.inf" | "-.Inf" | "-.INF" = scalar {
        return Some(f64::NEG_INFINITY);
    }
    if let ".nan" | ".NaN" | ".NAN" = scalar {
        return Some(f64::NAN.copysign(1.0));
    }
    if let Ok(float) = unpositive.parse::<f64>() {
        if float.is_finite() {
            return Some(float);
        }
    }
    None
}

fn int_node(i: i64) -> Node {
    if i < 0 {
        Node::NegInt(i)
    } else {
        Node::PosInt(i as u64)
    }
}

/// What a plain (unquoted, non-block) scalar means.
fn resolve_plain(v: &str) -> Result<Node, ReadError> {
    if v.is_empty() || parse_null(v) {
        return Ok(Node::Null);
    }
    if let Some(b) = parse_bool(v) {
        return Ok(Node::Bool(b));
    }
    if let Some(u) = parse_unsigned_int(v, u64::from_str_radix) {
        return Ok(Node::PosInt(u));
    }
    if let Some(i) = parse_negative_int(v, i64::from_str_radix) {
        return Ok(int_node(i));
    }
    // An integer outside 64 bits: serde_yaml read it as a 128-bit integer its
    // Value could not hold, and refused the document.
    if parse_unsigned_int(v, u128::from_str_radix).is_some()
        || parse_negative_int(v, i128::from_str_radix).is_some()
    {
        return Err(ReadError::Parse(format!(
            "integer out of range: {v} (a permit's integers are 64-bit)"
        )));
    }
    if !digits_but_not_number(v) {
        if let Some(f) = parse_f64(v) {
            return Ok(Node::Float(f));
        }
    }
    Ok(Node::Str(v.to_string()))
}

/// Identity of a scalar key, by serde_yaml's equality: `1`, `+1` and `0x1`
/// are one key, `1` and `"1"` are two (until they become JSON — see
/// [`to_json`]), every NaN is one key, `0.0` and `-0.0` are one key.
#[derive(Hash, PartialEq, Eq)]
enum KeyId {
    Null,
    Bool(bool),
    PosInt(u64),
    NegInt(i64),
    Nan,
    Float(u64),
    Str(String),
}

fn key_id(key: &Node) -> Result<KeyId, ReadError> {
    Ok(match key {
        Node::Null => KeyId::Null,
        Node::Bool(b) => KeyId::Bool(*b),
        Node::PosInt(u) => KeyId::PosInt(*u),
        Node::NegInt(i) => KeyId::NegInt(*i),
        Node::Float(f) if f.is_nan() => KeyId::Nan,
        Node::Float(f) => KeyId::Float(if *f == 0.0 { 0 } else { f.to_bits() }),
        Node::Str(s) => KeyId::Str(s.clone()),
        // serde_json cannot make a JSON key of one; the old reader failed there.
        Node::Seq(_) | Node::Map(_) => {
            return Err(ReadError::Parse(
                "a mapping key is a list or a map: a permit's keys are text".to_string(),
            ))
        }
    })
}

fn duplicate(key: &Node) -> ReadError {
    ReadError::Parse(match key {
        Node::Null => "duplicate entry with null key".to_string(),
        Node::Bool(b) => format!("duplicate entry with key `{b}`"),
        Node::PosInt(u) => format!("duplicate entry with key {u}"),
        Node::NegInt(i) => format!("duplicate entry with key {i}"),
        Node::Float(f) => format!("duplicate entry with key {f}"),
        Node::Str(s) => format!("duplicate entry with key {s:?}"),
        Node::Seq(_) | Node::Map(_) => "duplicate entry in YAML map".to_string(),
    })
}

enum Collection {
    Seq(Vec<Node>),
    Map {
        entries: Vec<(Node, Node)>,
        seen: HashSet<KeyId>,
        key: Option<Node>,
    },
}

struct Frame {
    collection: Collection,
    /// Inside `[…]` or `{…}`, at any depth.
    flow: bool,
}

/// Hand a finished node to its parent (or make it the document).
fn attach(stack: &mut [Frame], root: &mut Option<Node>, node: Node) -> Result<(), ReadError> {
    match stack.last_mut().map(|f| &mut f.collection) {
        None => *root = Some(node),
        Some(Collection::Seq(items)) => items.push(node),
        Some(Collection::Map { entries, seen, key }) => match key.take() {
            None => {
                if !seen.insert(key_id(&node)?) {
                    return Err(duplicate(&node));
                }
                *key = Some(node);
            }
            Some(k) => entries.push((k, node)),
        },
    }
    Ok(())
}

/// Characters refused anywhere in the text.
///
/// * What libyaml refused as "control characters are not allowed": C0 controls
///   other than TAB/LF/CR, DEL, C1 controls, U+FFFE, U+FFFF. saphyr reads them
///   as content.
/// * U+0085, U+2028, U+2029 written raw: line breaks to a YAML 1.1 reader
///   (libyaml, serde_yaml, PyYAML) and ordinary characters to a YAML 1.2 one
///   (saphyr). libyaml folded `"a<U+0085>b"` into `"a b"` and refused the same
///   character in a plain value; a comment holding one ended there for a 1.1
///   reader and the rest of the line became content. One text, two readings:
///   refused. Their escapes in a double-quoted scalar (`"\N"`, `"\L"`, `"\P"`) are
///   one reading everywhere, and fine.
fn refuse_characters(text: &str) -> Result<(), ReadError> {
    for (line, content) in text.split('\n').enumerate() {
        for c in content.chars() {
            let v = c as u32;
            let printable = v == 0x9
                || v == 0xA
                || v == 0xD
                || (0x20..=0x7E).contains(&v)
                || ((0xA0..=0xD7FF).contains(&v) && v != 0x2028 && v != 0x2029)
                || (0xE000..=0xFFFD).contains(&v)
                || (0x10000..=0x10FFFF).contains(&v);
            if !printable {
                return Err(ReadError::Parse(format!(
                    "character U+{v:04X} is not allowed (line {}): a control character, \
                     or a line break only some YAML readers see as one",
                    line + 1
                )));
            }
        }
    }
    Ok(())
}

/// The directives before the first `---`: libyaml accepted `%YAML 1.1`,
/// `%YAML 1.2` (once) and `%TAG`, and refused any other name or version;
/// saphyr reads past them.
fn check_directives(prefix: &str) -> Result<(), ReadError> {
    for line in prefix.lines().filter(|l| l.starts_with('%')) {
        let name: String = line[1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        let ok = match name.as_str() {
            "TAG" => true,
            "YAML" => {
                let rest = line[5..].trim_start_matches([' ', '\t']);
                let version: String = rest
                    .chars()
                    .take_while(|c| !matches!(c, ' ' | '\t' | '\r'))
                    .collect();
                let after = rest[version.len()..].trim_matches([' ', '\t', '\r']);
                let comment_ok = after.is_empty() || after.starts_with('#');
                let parsed = version
                    .split_once('.')
                    .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)));
                rest.len() < line.len() - 5
                    && comment_ok
                    && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    && matches!(parsed, Some((1, 1)) | Some((1, 2)))
            }
            _ => false,
        };
        if !ok {
            return Err(ReadError::Parse(format!(
                "unsupported YAML directive: {line:?} (only %YAML 1.1, %YAML 1.2 and %TAG)"
            )));
        }
    }
    Ok(())
}

/// Plain scalars inside `[…]`/`{…}` that libyaml and saphyr read differently.
/// libyaml read `[?a]` as the map `{a: null}` (saphyr: the text `"?a"`), and
/// refused `[:a]` and `[a:]` (saphyr: `":a"`, `{a: null}`). Refused, as libyaml
/// refused the last two — a list item must not change shape with the parser.
fn check_flow_plain(
    value: &str,
    chars: &[char],
    start: usize,
    end: usize,
) -> Result<(), ReadError> {
    let refuse = || {
        Err(ReadError::Parse(format!(
            "ambiguous plain scalar {value:?} inside [] or {{}}: quote it"
        )))
    };
    if value.starts_with(['?', ':']) {
        return refuse();
    }
    // libyaml refused `:` followed by one of `,?[]{}` in a plain scalar inside
    // `[]`/`{}` ("found unexpected ':'"); saphyr ends the scalar there, or
    // keeps `:?` as text. An empty scalar (the null after `["a":]`) has no
    // text of its own and was read alike by both.
    if !value.is_empty() {
        let src = &chars[start.min(chars.len())..(end + 2).min(chars.len())];
        if src
            .windows(2)
            .any(|w| w[0] == ':' && matches!(w[1], ',' | '?' | '[' | ']' | '{' | '}'))
        {
            return refuse();
        }
        let mut i = end;
        while chars.get(i) == Some(&' ') {
            i += 1;
        }
        if chars.get(i) == Some(&':') && matches!(chars.get(i + 1), Some(',' | ']' | '}')) {
            return refuse();
        }
    }
    Ok(())
}

/// Two places where saphyr and libyaml read a block scalar (`|`, `>`)
/// differently; both refused.
///
/// * Running to the end of a text with no final line break: saphyr reads a
///   break there anyway (`"a: |\n  x"` → `"x\n"`, libyaml `"x"`), and how many
///   depends on the chomping indicator and on the spaces of the last line.
/// * At the top level, a line at column 0: content for saphyr (YAML 1.2), the
///   end of the scalar for libyaml, whose block scalars are indented by at
///   least one space (`" |\n#c\n"`: saphyr `"#c\n"`, libyaml `""`).
fn check_block_scalar(
    chars: &[char],
    start: usize,
    end: usize,
    top_level: bool,
) -> Result<(), ReadError> {
    let end = end.min(chars.len());
    if end == chars.len() && !matches!(chars.last(), Some('\n' | '\r')) {
        return Err(ReadError::Parse(
            "a block scalar (`|` or `>`) at the end of the text needs a final line break"
                .to_string(),
        ));
    }
    if top_level {
        let body = &chars[start.min(end)..end];
        let mut first_line = true;
        let mut line_start = false;
        for c in body {
            if line_start && !first_line && !matches!(c, ' ' | '\n' | '\r') {
                return Err(ReadError::Parse(
                    "a top-level block scalar with a line at column 0: indent it".to_string(),
                ));
            }
            line_start = matches!(c, '\n' | '\r');
            if line_start {
                first_line = false;
            }
        }
    }
    Ok(())
}

/// libyaml's rule for an implicit key (one not introduced by `?`): it starts
/// and is followed by its `:` on one line. saphyr also takes, inside `{}`, a
/// key whose `:` is on a later line (`{a\n: b}`) or a key written over two
/// lines; libyaml refused both.
fn check_implicit_key(
    chars: &[char],
    start: usize,
    end: usize,
    lines: (usize, usize),
) -> Result<(), ReadError> {
    // Explicit `? key`: no restriction.
    let mut b = start;
    while b > 0 && matches!(chars[b - 1], ' ' | '\t') {
        b -= 1;
    }
    if b > 0 && chars[b - 1] == '?' {
        return Ok(());
    }
    // The next thing that is not blank, a line break or a comment.
    let mut i = end;
    let mut crossed_line = lines.0 != lines.1;
    while let Some(&c) = chars.get(i) {
        match c {
            ' ' | '\t' => i += 1,
            '\n' | '\r' => {
                crossed_line = true;
                i += 1;
            }
            '#' if i == 0 || matches!(chars[i - 1], ' ' | '\t' | '\n' | '\r') => {
                while chars.get(i).is_some_and(|c| !matches!(c, '\n' | '\r')) {
                    i += 1;
                }
            }
            _ => break,
        }
    }
    if crossed_line && chars.get(i) == Some(&':') {
        return Err(ReadError::Parse(
            "a mapping key and its `:` must be on one line (or write the key as `? key`)"
                .to_string(),
        ));
    }
    Ok(())
}

/// libyaml read `%` at the start of any line as a directive, and refused one
/// after the document had begun — inside a top-level block scalar, say, where
/// saphyr reads it as content. The same for `...` with no document before it.
fn check_line_starts(chars: &[char], directives_end: Option<usize>) -> Result<(), ReadError> {
    let limit = directives_end.unwrap_or(0);
    let mut line_start = true;
    for (i, c) in chars.iter().enumerate() {
        if line_start {
            if *c == '%' && i >= limit {
                return Err(ReadError::Parse(
                    "a line starting with `%` after the directives (a YAML 1.1 reader \
                     takes it for a directive)"
                        .to_string(),
                ));
            }
            if directives_end.is_none_or(|end| i < end)
                && chars[i..].starts_with(&['.', '.', '.'])
                && chars
                    .get(i + 3)
                    .is_none_or(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
            {
                return Err(ReadError::Parse(
                    "a document end marker (`...`) before the document".to_string(),
                ));
            }
        }
        line_start = matches!(c, '\n' | '\r');
    }
    Ok(())
}

/// Read the one document of `text` into a tree.
fn read(text: &str) -> Result<Node, ReadError> {
    refuse_characters(text)?;
    let chars: Vec<char> = text.chars().collect();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Node> = None;
    let mut documents = 0usize;
    let mut directives_end = None;
    for event in Parser::new_from_str(text) {
        let (event, span) = event.map_err(|e| ReadError::Parse(e.to_string()))?;
        let at = || {
            format!(
                "at line {} column {}",
                span.start.line(),
                span.start.col() + 1
            )
        };
        let in_flow = stack.last().is_some_and(|f| f.flow);
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    return Err(ReadError::Parse(
                        "deserializing from YAML containing more than one document is not \
                         supported"
                            .to_string(),
                    ));
                }
                let end = span.start.index().min(chars.len());
                check_directives(&chars[..end].iter().collect::<String>())?;
                directives_end = Some(end);
            }
            Event::Alias(_) => return Err(refuse_anchor("an alias")),
            Event::Scalar(value, style, anchor, tag) => {
                if anchor != 0 {
                    return Err(refuse_anchor("an anchor"));
                }
                if tag.is_some() {
                    return Err(refuse_tag());
                }
                let node = match style {
                    ScalarStyle::Plain => {
                        // libyaml could not start a plain scalar with an
                        // indicator; saphyr reads `[>x]` or `[|x]` as text.
                        if value.starts_with([
                            '|', '>', '@', '`', '%', '!', '&', '*', '#', ',', '[', ']', '{', '}',
                            '\'', '"',
                        ]) {
                            return Err(ReadError::Parse(format!(
                                "plain scalar {value:?} starts with a YAML indicator: quote it"
                            )));
                        }
                        if in_flow {
                            check_flow_plain(&value, &chars, span.start.index(), span.end.index())?;
                        }
                        resolve_plain(&value)?
                    }
                    ScalarStyle::Literal | ScalarStyle::Folded => {
                        check_block_scalar(
                            &chars,
                            span.start.index(),
                            span.end.index(),
                            stack.is_empty(),
                        )?;
                        Node::Str(value.into_owned())
                    }
                    _ => Node::Str(value.into_owned()),
                };
                let is_key = matches!(
                    stack.last(),
                    Some(Frame {
                        collection: Collection::Map { key: None, .. },
                        ..
                    })
                );
                if is_key && !matches!(style, ScalarStyle::Literal | ScalarStyle::Folded) {
                    check_implicit_key(
                        &chars,
                        span.start.index(),
                        span.end.index(),
                        (span.start.line(), span.end.line()),
                    )?;
                }
                attach(&mut stack, &mut root, node)?;
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag)
                if anchor != 0 || tag.is_some() =>
            {
                return Err(if anchor != 0 {
                    refuse_anchor("an anchor")
                } else {
                    refuse_tag()
                });
            }
            Event::SequenceStart(..) | Event::MappingStart(..) if stack.len() >= MAX_DEPTH => {
                return Err(ReadError::Parse(format!(
                    "recursion limit exceeded {}",
                    at()
                )));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                let flow =
                    in_flow || matches!(chars.get(span.start.index()), Some('[') | Some('{'));
                let collection = if matches!(event, Event::SequenceStart(..)) {
                    Collection::Seq(Vec::new())
                } else {
                    Collection::Map {
                        entries: Vec::new(),
                        seen: HashSet::new(),
                        key: None,
                    }
                };
                stack.push(Frame { collection, flow });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let node = match stack.pop().map(|f| f.collection) {
                    Some(Collection::Seq(items)) => Node::Seq(items),
                    Some(Collection::Map { entries, .. }) => Node::Map(entries),
                    None => return Err(ReadError::Parse(format!("unbalanced YAML {}", at()))),
                };
                attach(&mut stack, &mut root, node)?;
            }
        }
    }
    check_line_starts(&chars, directives_end)?;
    // An empty stream (nothing, blanks, comments only) is null, as serde_yaml
    // read it.
    Ok(root.unwrap_or(Node::Null))
}

// ── Into JSON ───────────────────────────────────────────────────────────────

/// A scalar serialised the way serde_yaml's `Value` serialised it, so that
/// serde_json turns it into a JSON key exactly as it did before.
impl serde::Serialize for Node {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Node::Null => s.serialize_unit(),
            Node::Bool(b) => s.serialize_bool(*b),
            Node::PosInt(u) => s.serialize_u64(*u),
            Node::NegInt(i) => s.serialize_i64(*i),
            Node::Float(f) => s.serialize_f64(*f),
            Node::Str(v) => s.serialize_str(v),
            Node::Seq(items) => s.collect_seq(items),
            Node::Map(entries) => s.collect_map(entries.iter().map(|(k, v)| (k, v))),
        }
    }
}

/// The JSON key serde_json makes of a YAML key (`1` → `"1"`, `true` →
/// `"true"`); a null key is refused, as serde_json refused it before.
fn json_key(key: &Node) -> Result<String, String> {
    let probe = serde_json::to_value(Node::Map(vec![(key.clone(), Node::Null)]))
        .map_err(|e| e.to_string())?;
    match probe {
        serde_json::Value::Object(map) if map.len() == 1 => {
            Ok(map.into_iter().next().map(|(k, _)| k).unwrap_or_default())
        }
        _ => Err("a mapping key could not be read as text".to_string()),
    }
}

/// A YAML tree as JSON — the conversion serde_json applied to serde_yaml's
/// `Value`, with one refusal added: two YAML keys that are one JSON key
/// (`1` and `"1"`, `true` and `"true"`). serde_json kept the last in silence,
/// so a permit read as `1: allow` by its reviewer could be signed with the
/// `"1": deny` below it; the independent verifier refuses it too.
fn to_json(node: Node) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    Ok(match node {
        Node::Null => Value::Null,
        Node::Bool(b) => Value::Bool(b),
        Node::PosInt(u) => Value::from(u),
        Node::NegInt(i) => Value::from(i),
        // Non-finite becomes null here, as it did through serde_json before.
        Node::Float(f) => serde_json::to_value(f).map_err(|e| e.to_string())?,
        Node::Str(s) => Value::String(s),
        Node::Seq(items) => Value::Array(items.into_iter().map(to_json).collect::<Result<_, _>>()?),
        Node::Map(entries) => {
            let mut map = serde_json::Map::new();
            for (k, v) in entries {
                let key = json_key(&k)?;
                let value = to_json(v)?;
                if map.insert(key.clone(), value).is_some() {
                    return Err(format!(
                        "duplicate key once read as text: {key:?} (two YAML keys, one JSON key)"
                    ));
                }
            }
            Value::Object(map)
        }
    })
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
    let node = read(yaml_text).map_err(|e| match e {
        ReadError::Refused(m) => PimatikaError::CanonError(m),
        ReadError::Parse(m) => PimatikaError::CanonError(format!("yaml parse: {m}")),
    })?;
    let value = to_json(node).map_err(|e| PimatikaError::CanonError(format!("yaml parse: {e}")))?;
    normalize(value)
}

/// YAML text as a JSON value, refusing a duplicate key, an anchor, an alias,
/// a tag and a literal tab outside quotes — the rules [`parse_value`] applies,
/// so that the signer reads a draft as the loader will read the permit.
///
/// A duplicate key: straight into serde_json, the last occurrence won in
/// silence — a contract read as `max_payload_kb: 64` by its reviewer was signed
/// and enforced with the 999999 written below it. Every parse of a permit goes
/// through here, the signer's included.
pub fn yaml_to_json(yaml_text: &str) -> Result<serde_json::Value, String> {
    reject_tabs(yaml_text).map_err(|e| e.to_string())?;
    to_json(read(yaml_text).map_err(ReadError::message)?)
}

// ── Writing YAML ────────────────────────────────────────────────────────────

/// The words YAML 1.1 (PyYAML's `safe_load`, which the integrations use) or
/// YAML 1.2 read as something other than a string, in any case.
const NOT_PLAIN: &[&str] = &[
    "y", "n", "yes", "no", "on", "off", "true", "false", "null", "nan", "inf", "infinity",
];

/// Whether `s` can be written unquoted and read back as the same string by
/// this reader, by serde_yaml, by PyYAML in YAML 1.1 and by the independent
/// verifier: a word that starts with a letter and holds no YAML indicator.
fn plain_safe(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && s.len() <= 100
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '@' | '+' | '-' | ' ')
        })
        && !s.ends_with([' ', ':'])
        && !s.contains(": ")
        && !s.contains("  ")
        && !NOT_PLAIN.contains(&s.to_ascii_lowercase().as_str())
        && matches!(resolve_plain(s), Ok(Node::Str(_)))
}

/// A string as a YAML double-quoted scalar. Every character a YAML 1.1 or 1.2
/// reader could fold, drop or refuse is escaped: C0 and C1 controls, DEL, the
/// YAML 1.1 line breaks (U+0085, U+2028, U+2029), the BOM and the two
/// non-characters U+FFFE/U+FFFF.
fn quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20
                || (0x7f..=0x9f).contains(&(c as u32))
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
                ) =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn scalar_text(v: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match v {
        Value::Null => Some("null".to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if plain_safe(s) => Some(s.clone()),
        Value::String(s) => Some(quoted(s)),
        Value::Array(a) if a.is_empty() => Some("[]".to_string()),
        Value::Object(m) if m.is_empty() => Some("{}".to_string()),
        _ => None,
    }
}

fn emit_map(
    map: &serde_json::Map<String, serde_json::Value>,
    indent: usize,
    inline_first: bool,
    out: &mut String,
) {
    let pad = " ".repeat(indent);
    for (i, (k, v)) in map.iter().enumerate() {
        if !(i == 0 && inline_first) {
            out.push_str(&pad);
        }
        let key = if plain_safe(k) { k.clone() } else { quoted(k) };
        // A long key is written explicitly (`? key` / `: value`): an implicit
        // key is limited to 1024 characters by libyaml and by YAML itself.
        let explicit = key.chars().count() > 200;
        if explicit {
            out.push_str("? ");
            out.push_str(&key);
            out.push('\n');
            out.push_str(&pad);
        } else {
            out.push_str(&key);
        }
        out.push(':');
        match (scalar_text(v), v) {
            (Some(text), _) => {
                out.push(' ');
                out.push_str(&text);
                out.push('\n');
            }
            (None, serde_json::Value::Object(m)) => {
                out.push('\n');
                emit_map(m, indent + 2, false, out);
            }
            (None, serde_json::Value::Array(a)) => {
                out.push('\n');
                emit_seq(a, if explicit { indent + 2 } else { indent }, false, out);
            }
            (None, _) => unreachable!("every scalar has a text"),
        }
    }
}

fn emit_seq(items: &[serde_json::Value], indent: usize, inline_first: bool, out: &mut String) {
    let pad = " ".repeat(indent);
    for (i, v) in items.iter().enumerate() {
        if !(i == 0 && inline_first) {
            out.push_str(&pad);
        }
        out.push_str("- ");
        match (scalar_text(v), v) {
            (Some(text), _) => {
                out.push_str(&text);
                out.push('\n');
            }
            (None, serde_json::Value::Object(m)) => emit_map(m, indent + 2, true, out),
            (None, serde_json::Value::Array(a)) => emit_seq(a, indent + 2, true, out),
            (None, _) => unreachable!("every scalar has a text"),
        }
    }
}

/// A JSON value as block YAML, read back identically by this reader, by
/// serde_yaml 0.9 and by PyYAML (both loaders). Strings are plain only when
/// nothing can read them as anything else; otherwise double-quoted.
pub fn to_yaml_string(value: &serde_json::Value) -> String {
    let mut out = String::new();
    match value {
        serde_json::Value::Object(m) if !m.is_empty() => emit_map(m, 0, false, &mut out),
        serde_json::Value::Array(a) if !a.is_empty() => emit_seq(a, 0, false, &mut out),
        v => {
            out.push_str(&scalar_text(v).unwrap_or_default());
            out.push('\n');
        }
    }
    out
}

// ── Canonical form ──────────────────────────────────────────────────────────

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

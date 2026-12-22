use crate::types::{PimatikaError, ResolvedTarget};
use url::{Host, Url};

/// Redact a target string for safe inclusion in logs, error messages, and
/// evidence records.
///
/// Removes URL userinfo (credentials), the query string, and the fragment —
/// any of which may carry secrets (passwords, API tokens). The scheme, host,
/// port, and path are retained so the redacted value stays diagnostically
/// useful. Best-effort: input that does not parse as a URL is redacted at the
/// string level ([`redact_unparseable`]).
///
/// Callers MUST route any invalid/attacker-controlled target through this
/// before it reaches a decision's `target`/`decision_detail` field or an
/// `PimatikaError::InvalidTarget` message.
pub fn sanitize_target(raw: &str) -> String {
    // A URL without a host (`user:pw@host` parses as scheme `user` with an
    // opaque path) keeps the credential in its path: redact it as a string.
    if let Some(url) = Url::parse(raw).ok().filter(|u| u.host_str().is_some()) {
        let mut out = format!("{}://", url.scheme());
        if let Some(host) = url.host_str() {
            out.push_str(host);
        }
        if let Some(port) = url.port() {
            out.push(':');
            out.push_str(&port.to_string());
        }
        // Path retained; query + fragment dropped; userinfo never emitted.
        out.push_str(url.path());
        return out;
    }
    redact_unparseable(raw)
}

/// String-level redaction for input that does not parse as a URL: drop
/// everything from the first `?`/`#`, and replace any `userinfo@` authority
/// prefix with a marker so credentials never survive into a message.
fn redact_unparseable(raw: &str) -> String {
    let cut = raw.find(['?', '#']).unwrap_or(raw.len());
    let s = &raw[..cut];
    // The authority starts after `scheme:` and any slashes. Malformed forms
    // such as `https:user:pw@host` or `user:pw@host` have no `://`, so the
    // scheme is recognised by its syntax rather than by the separator.
    let mut after = 0;
    if let Some(colon) = s.find(':') {
        let scheme = &s[..colon];
        let is_scheme = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if is_scheme {
            after = colon + 1;
            while s[after..].starts_with(['/', '\\']) {
                after += 1;
            }
        }
    }
    let auth_end = s[after..]
        .find(['/', '\\'])
        .map(|j| after + j)
        .unwrap_or(s.len());
    let authority = &s[after..auth_end];
    if let Some(at) = authority.rfind('@') {
        return format!(
            "{}REDACTED@{}{}",
            &s[..after],
            &authority[at + 1..],
            &s[auth_end..]
        );
    }
    s.to_string()
}

/// The well-known default port for a scheme — IT AND the industrial/OT schemes
/// naZelo governs (its first vertical: Modbus, S7, MQTT, OPC-UA, CoAP, DNP3,
/// BACnet). A scheme not listed is not rejected: it is valid when the target
/// names a port explicitly, so a bespoke or future protocol is never locked out
/// of the signed contract model. The verified core stays domain-neutral; the
/// vocabulary is a table, not a closed enum.
fn default_port_for(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" | "grpc" => Some(443),
        "modbus" => Some(502),
        "s7" => Some(102),
        "mqtt" => Some(1883),
        "mqtts" => Some(8883),
        "opc.tcp" => Some(4840),
        "coap" => Some(5683),
        "coaps" => Some(5684),
        "dnp3" => Some(20000),
        "bacnet" => Some(47808),
        "enip" => Some(44818),
        // SLMP has no IANA port; 5007 is the common MELSEC value, overridable
        // by naming a port in the target.
        "slmp" => Some(5007),
        "fins" => Some(9600),
        "ads" => Some(48898),
        _ => None,
    }
}

// INVARIANT: Pimatika does NOT follow HTTP redirects.
pub fn resolve(raw: &str) -> Result<ResolvedTarget, PimatikaError> {
    let url = Url::parse(raw).map_err(|e| {
        PimatikaError::InvalidTarget(format!("parse failed: {}: {e}", sanitize_target(raw)))
    })?;

    let scheme = url.scheme().to_ascii_lowercase();

    // Reject URL credentials (userinfo). A credential-bearing target such as
    // `https://user:pass@host` would otherwise pass resolution and leak the
    // secret into evidence logs. Because permit contracts, overlay restricted
    // targets, and runtime requests all flow through `resolve`, this single
    // check closes the gap across every caller. The message uses the redacted
    // form so the credential itself is never echoed into the error.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(PimatikaError::InvalidTarget(format!(
            "userinfo (credentials) not allowed in target: {}",
            sanitize_target(raw)
        )));
    }

    if url.query().is_some() {
        return Err(PimatikaError::InvalidTarget(format!(
            "query string not allowed: {}",
            sanitize_target(raw)
        )));
    }
    if url.fragment().is_some() {
        return Err(PimatikaError::InvalidTarget(format!(
            "fragment not allowed: {}",
            sanitize_target(raw)
        )));
    }

    let host = match url.host() {
        Some(Host::Domain(d)) => {
            if d.is_empty() {
                return Err(PimatikaError::InvalidTarget(format!(
                    "empty host: {}",
                    sanitize_target(raw)
                )));
            }
            d.to_ascii_lowercase()
        }
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        None => {
            return Err(PimatikaError::InvalidTarget(format!(
                "empty host: {}",
                sanitize_target(raw)
            )))
        }
    };

    // Port from the target, else the scheme's well-known default. A scheme with
    // no known default (a bespoke or future protocol) is NOT rejected — it is
    // valid if the target names a port explicitly, so the signed contract model
    // is domain-neutral, never locked to web schemes.
    let port = match url.port().or_else(|| default_port_for(scheme.as_str())) {
        Some(p) => Some(p),
        None => {
            return Err(PimatikaError::InvalidTarget(format!(
                "scheme {scheme} has no default port; name the port explicitly: {}",
                sanitize_target(raw)
            )))
        }
    };

    let path_str = url.path();

    // Only gRPC carries a path (its method); every other scheme — HTTP(S) and the
    // OT protocols alike — is a host:port target, so a path is rejected.
    if scheme != "grpc" && !path_str.is_empty() && path_str != "/" {
        return Err(PimatikaError::InvalidTarget(format!(
            "{scheme} target must not include a path: {}",
            sanitize_target(raw)
        )));
    }

    if scheme == "grpc" {
        let method = path_str.strip_prefix('/').unwrap_or(path_str);
        if method.is_empty() {
            return Err(PimatikaError::InvalidTarget(format!(
                "grpc target must include non-empty /MethodName: {}",
                sanitize_target(raw)
            )));
        }
        if method.contains('/') {
            return Err(PimatikaError::InvalidTarget(format!(
                "grpc target must have exactly one method segment: {}",
                sanitize_target(raw)
            )));
        }
    }

    let path = if path_str.is_empty() || path_str == "/" {
        None
    } else {
        Some(path_str.to_string())
    };

    Ok(ResolvedTarget {
        scheme,
        host,
        port,
        path,
    })
}

/// Canonical string key for a `ResolvedTarget`, suitable as a stable
/// dedup/aggregation key (e.g. drift accounting). Equivalent input forms
/// (default-port elision, host casing, etc.) collapse to the same key
/// because they all collapse to the same `ResolvedTarget` first.
///
/// The key is also a target: a drift proposal carries it into an overlay, which
/// resolves it again. So it stays a valid URL, and an IPv6 host keeps the
/// brackets `resolve` removed.
pub fn canonical_key(r: &ResolvedTarget) -> String {
    let mut out = if r.host.contains(':') {
        format!("{}://[{}]", r.scheme, r.host)
    } else {
        format!("{}://{}", r.scheme, r.host)
    };
    if let Some(p) = r.port {
        out.push(':');
        out.push_str(&p.to_string());
    }
    if let Some(path) = &r.path {
        out.push_str(path);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn ot_schemes_resolve_with_default_ports() {
        for (t, host, port) in [
            ("modbus://plc.local", "plc.local", 502u16),
            ("s7://192.168.1.10", "192.168.1.10", 102),
            ("mqtt://broker", "broker", 1883),
            ("opc.tcp://server", "server", 4840),
            ("bacnet://ctrl", "ctrl", 47808),
            ("enip://plc", "plc", 44818),
            ("slmp://plc", "plc", 5007),
            ("fins://plc", "plc", 9600),
            ("ads://plc", "plc", 48898),
        ] {
            let r = resolve(t).unwrap_or_else(|e| panic!("{t}: {e}"));
            assert_eq!(r.host, host, "{t}");
            assert_eq!(r.port, Some(port), "{t}");
        }
    }

    #[test]
    fn unknown_scheme_needs_explicit_port() {
        assert!(resolve("weird://host").is_err()); // no default port
        let r = resolve("weird://host:1234").unwrap(); // explicit -> ok
        assert_eq!(r.port, Some(1234));
    }

    #[test]
    fn ot_target_rejects_a_path() {
        assert!(resolve("modbus://plc/coil").is_err());
    }

    use super::*;

    #[test]
    fn https_default_port_equivalence() {
        let a = resolve("https://api.example.com").unwrap();
        let b = resolve("https://api.example.com:443").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port, Some(443));
    }

    #[test]
    fn http_default_port_equivalence() {
        let a = resolve("http://api.example.com").unwrap();
        let b = resolve("http://api.example.com:80").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port, Some(80));
    }

    #[test]
    fn grpc_default_port_equivalence() {
        let a = resolve("grpc://svc/DoThing").unwrap();
        let b = resolve("grpc://svc:443/DoThing").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port, Some(443));
    }

    #[test]
    fn resolve_uses_default_port_normalization() {
        let resolved = resolve("https://api.example.com:443").unwrap();
        assert_eq!(resolved, resolve("https://api.example.com").unwrap());
    }

    #[test]
    fn grpc_requires_method_path() {
        assert!(resolve("grpc://service-name").is_err());
        assert!(resolve("grpc://service-name/").is_err());
    }

    #[test]
    fn grpc_rejects_multi_segment_method() {
        assert!(resolve("grpc://svc/Foo/Bar").is_err());
    }

    #[test]
    fn grpc_accepts_valid_method() {
        let r = resolve("grpc://svc/DoThing").unwrap();
        assert_eq!(r.scheme, "grpc");
        assert_eq!(r.host, "svc");
        assert_eq!(r.path.as_deref(), Some("/DoThing"));
    }

    #[test]
    fn ipv6_host_with_explicit_port() {
        let r = resolve("https://[::1]:8443").unwrap();
        assert_eq!(r.host, "::1");
        assert_eq!(r.port, Some(8443));
    }

    #[test]
    fn ipv6_default_port_normalization() {
        let a = resolve("https://[::1]").unwrap();
        let b = resolve("https://[::1]:443").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port, Some(443));
    }

    #[test]
    fn invalid_form_rejected() {
        assert!(resolve("https://[::1").is_err());
        assert!(resolve("http://").is_err());
    }

    #[test]
    fn sanitize_target_strips_userinfo_query_fragment() {
        let s = sanitize_target("https://user:s3cr3t@api.example.com/x?token=abc123#frag");
        assert!(!s.contains("user"), "username leaked: {s}");
        assert!(!s.contains("s3cr3t"), "password leaked: {s}");
        assert!(!s.contains("token"), "query leaked: {s}");
        assert!(!s.contains("abc123"), "query value leaked: {s}");
        assert!(!s.contains("frag"), "fragment leaked: {s}");
        assert!(s.starts_with("https://api.example.com"));
    }

    #[test]
    fn sanitize_target_grpc_userinfo_removed() {
        let s = sanitize_target("grpc://user:pass@svc/DoThing");
        assert_eq!(s, "grpc://svc/DoThing");
    }

    #[test]
    fn sanitize_target_unparseable_input_redacted() {
        // Not a valid URL (space) — string-level redaction must still drop the
        // query token and any userinfo.
        let s = sanitize_target("https://user:tok3n@ho st/x?secret=y");
        assert!(!s.contains("tok3n"), "userinfo leaked: {s}");
        assert!(!s.contains("secret"), "query leaked: {s}");
        assert!(!s.contains('y') || !s.contains("secret=y"));
    }

    #[test]
    fn sanitize_target_malformed_authority_redacted() {
        // No `://`: the authority must still be found, and a failed parse must
        // never echo the password into errors or evidence.
        for raw in [
            "https:user:REVIEW_SECRET@host:badport",
            "https:/user:REVIEW_SECRET@host:badport/x",
            "https:\\\\user:REVIEW_SECRET@host:badport",
            "user:REVIEW_SECRET@host:badport",
        ] {
            let s = sanitize_target(raw);
            assert!(!s.contains("REVIEW_SECRET"), "credential leaked: {s}");
            let err = resolve(raw).unwrap_err().to_string();
            assert!(!err.contains("REVIEW_SECRET"), "credential leaked: {err}");
        }
    }

    #[test]
    fn credential_bearing_targets_rejected() {
        // Username only, password only, and both — all must be rejected
        // across every supported scheme.
        assert!(resolve("https://user@api.example.com").is_err());
        assert!(resolve("https://user:pass@api.example.com").is_err());
        assert!(resolve("https://:pass@api.example.com").is_err());
        assert!(resolve("http://user:pass@api.example.com").is_err());
        assert!(resolve("grpc://user:pass@svc/DoThing").is_err());
        // The equivalent credential-free targets still resolve.
        assert!(resolve("https://api.example.com").is_ok());
        assert!(resolve("grpc://svc/DoThing").is_ok());
    }

    #[test]
    fn canonical_key_resolves_back_to_the_same_target() {
        for raw in [
            "https://api.example.com",
            "https://[::1]",
            "https://[2001:db8::1]:8443",
            "grpc://[::1]/DoThing",
            "modbus://[fd00::10]",
            "weird://host:1234",
        ] {
            let resolved = resolve(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            let key = canonical_key(&resolved);
            let again = resolve(&key).unwrap_or_else(|e| panic!("{raw} -> {key}: {e}"));
            assert_eq!(again, resolved, "{raw} -> {key}");
        }
        assert_eq!(
            canonical_key(&resolve("https://[::1]").unwrap()),
            "https://[::1]:443"
        );
    }
}

//! Request canonicalisation (architecture doc section 6.2).
//!
//! Policy matching against non-canonical input is a well-worn source of authorisation
//! bypass. Every request is reduced to a single unambiguous form *before* policy sees it,
//! and the request forwarded upstream is rebuilt from that canonical form rather than
//! relayed as raw bytes. Matching on a canonical form while forwarding the original bytes
//! reintroduces every parser-differential bypass canonicalisation exists to prevent.

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use std::collections::HashMap;
use unicode_normalization::UnicodeNormalization;

/// Characters escaped when rebuilding a path segment for the upstream request.
/// `/` is included so that a decoded segment can never reintroduce a separator.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'%')
    .add(b'/')
    .add(b'\\')
    .add(b'^')
    .add(b'|');

/// Characters escaped when rebuilding a query key or value.
const QUERY_PART: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'%')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b'\\');

/// Headers that are connection-scoped and must never be forwarded.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers stripped because the proxy owns them, not the client.
///
/// `authorization` is the load-bearing entry: the workload's credential must never reach
/// the upstream, and any client-supplied value is discarded rather than merged.
const PROXY_OWNED: &[&str] = &[
    "authorization",
    "host",
    "x-proxy-token",
    "x-proxy-session",
    "content-length",
];

/// Headers that may appear at most once. Duplicates are how request smuggling and
/// parser-differential attacks get their footing, so they are rejected outright.
const SINGULAR: &[&str] = &["content-length", "host", "content-type"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanonError {
    #[error("path is not valid UTF-8")]
    InvalidUtf8,
    #[error("path or query contains a null byte")]
    NullByte,
    #[error("input is multiply percent-encoded")]
    DoubleEncoded,
    #[error("path traversal escapes the root")]
    TraversalEscapesRoot,
    #[error("ambiguous message framing: both content-length and transfer-encoding present")]
    AmbiguousFraming,
    #[error("header `{0}` appears more than once but must be singular")]
    DuplicateSingularHeader(String),
    #[error("header name or value is not valid")]
    InvalidHeader,
}

/// A request reduced to unambiguous form. Policy evaluates this, and the upstream
/// request is rebuilt from it.
#[derive(Debug, Clone)]
pub struct CanonicalRequest {
    pub method: String,
    /// Decoded, normalised path segments. No empty, `.` or `..` segments survive.
    pub segments: Vec<String>,
    /// Whether the original path had a meaningful trailing slash (some upstreams differ).
    pub trailing_slash: bool,
    /// Decoded query parameters, order preserved. Duplicates are retained: dropping them
    /// would hide ambiguity from the policy layer, which is where it gets adjudicated.
    pub query: Vec<(String, String)>,
    /// Headers with hop-by-hop and proxy-owned entries removed. Lowercase names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl CanonicalRequest {
    /// The decoded path used for policy matching, e.g. `/repos/acme/service-a/issues`.
    pub fn path(&self) -> String {
        let mut p = String::from("/");
        p.push_str(&self.segments.join("/"));
        if self.trailing_slash && !self.segments.is_empty() {
            p.push('/');
        }
        p
    }

    /// The path re-encoded for the upstream request. Derived from the canonical
    /// segments, never from the original bytes.
    pub fn forward_path(&self) -> String {
        let mut p = String::from("/");
        let encoded: Vec<String> = self
            .segments
            .iter()
            .map(|s| utf8_percent_encode(s, PATH_SEGMENT).to_string())
            .collect();
        p.push_str(&encoded.join("/"));
        if self.trailing_slash && !self.segments.is_empty() {
            p.push('/');
        }
        p
    }

    /// The query string re-encoded for the upstream request.
    pub fn forward_query(&self) -> Option<String> {
        if self.query.is_empty() {
            return None;
        }
        let parts: Vec<String> = self
            .query
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    utf8_percent_encode(k, QUERY_PART).to_string()
                } else {
                    format!(
                        "{}={}",
                        utf8_percent_encode(k, QUERY_PART),
                        utf8_percent_encode(v, QUERY_PART)
                    )
                }
            })
            .collect();
        Some(parts.join("&"))
    }

    /// First value for a query key, or `None`.
    pub fn query_first(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// How many times a query key appears. Used to reject ambiguity on constrained keys.
    pub fn query_count(&self, key: &str) -> usize {
        self.query.iter().filter(|(k, _)| k == key).count()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    }
}

/// Percent-decode exactly once, then verify a second decode is a no-op.
///
/// Decoding repeatedly until stable would *accept* double-encoded input, which is the
/// bypass. Decoding once and rejecting anything that would decode further is the control.
fn decode_once(raw: &str) -> Result<String, CanonError> {
    let first = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| CanonError::InvalidUtf8)?
        .into_owned();

    let second = percent_decode_str(&first)
        .decode_utf8()
        .map_err(|_| CanonError::InvalidUtf8)?
        .into_owned();

    if second != first {
        return Err(CanonError::DoubleEncoded);
    }
    if first.contains('\0') {
        return Err(CanonError::NullByte);
    }
    Ok(first)
}

/// Resolve `.` and `..`, collapse duplicate slashes, and reject traversal past the root.
fn resolve_segments(decoded: &str) -> Result<Vec<String>, CanonError> {
    let mut out: Vec<String> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if out.pop().is_none() {
                    return Err(CanonError::TraversalEscapesRoot);
                }
            }
            s => out.push(s.to_string()),
        }
    }
    Ok(out)
}

fn canonical_path(raw_path: &str) -> Result<(Vec<String>, bool), CanonError> {
    let decoded = decode_once(raw_path)?;
    // NFC before segmentation so that matching and forwarding agree on the same form.
    // We normalise rather than reject so legitimate non-ASCII paths still work; this is
    // safe only because the forwarded request is rebuilt from the normalised form.
    let normalised: String = decoded.nfc().collect();
    let trailing = normalised.len() > 1 && normalised.ends_with('/');
    let segments = resolve_segments(&normalised)?;
    Ok((segments, trailing))
}

fn canonical_query(raw_query: Option<&str>) -> Result<Vec<(String, String)>, CanonError> {
    let Some(q) = raw_query else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        // `+` means space in query strings; normalise before decoding.
        let k = decode_once(&k.replace('+', " "))?;
        let v = decode_once(&v.replace('+', " "))?;
        let k: String = k.nfc().collect();
        let v: String = v.nfc().collect();
        out.push((k, v));
    }
    Ok(out)
}

fn canonical_headers(raw: &[(String, String)]) -> Result<Vec<(String, String)>, CanonError> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut has_cl = false;
    let mut has_te = false;

    for (k, _) in raw {
        let lk = k.to_ascii_lowercase();
        *counts.entry(lk.clone()).or_insert(0) += 1;
        if lk == "content-length" {
            has_cl = true;
        }
        if lk == "transfer-encoding" {
            has_te = true;
        }
    }

    if has_cl && has_te {
        return Err(CanonError::AmbiguousFraming);
    }
    for name in SINGULAR {
        if counts.get(*name).copied().unwrap_or(0) > 1 {
            return Err(CanonError::DuplicateSingularHeader((*name).to_string()));
        }
    }

    // Anything named in `Connection` is connection-scoped for this hop and must also go.
    let mut extra_hop: Vec<String> = Vec::new();
    for (k, v) in raw {
        if k.to_ascii_lowercase() == "connection" {
            for token in v.split(',') {
                extra_hop.push(token.trim().to_ascii_lowercase());
            }
        }
    }

    let mut out = Vec::new();
    for (k, v) in raw {
        let lk = k.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lk.as_str())
            || PROXY_OWNED.contains(&lk.as_str())
            || extra_hop.contains(&lk)
        {
            continue;
        }
        if v.contains('\0') || v.contains('\r') || v.contains('\n') {
            return Err(CanonError::InvalidHeader);
        }
        out.push((lk, v.clone()));
    }
    Ok(out)
}

/// Reduce a request to canonical form. Rejects rather than guesses on ambiguity.
pub fn canonicalise(
    method: &str,
    raw_path: &str,
    raw_query: Option<&str>,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> Result<CanonicalRequest, CanonError> {
    let (segments, trailing_slash) = canonical_path(raw_path)?;
    let query = canonical_query(raw_query)?;
    let headers = canonical_headers(headers)?;

    Ok(CanonicalRequest {
        method: method.to_ascii_uppercase(),
        segments,
        trailing_slash,
        query,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(path: &str) -> Result<CanonicalRequest, CanonError> {
        canonicalise("GET", path, None, &[], Vec::new())
    }

    #[test]
    fn plain_path_is_unchanged() {
        let r = c("/repos/acme/service-a/issues").unwrap();
        assert_eq!(r.path(), "/repos/acme/service-a/issues");
        assert_eq!(r.forward_path(), "/repos/acme/service-a/issues");
    }

    #[test]
    fn duplicate_slashes_collapse() {
        assert_eq!(c("//repos///acme//issues").unwrap().path(), "/repos/acme/issues");
    }

    #[test]
    fn dot_segments_resolve() {
        assert_eq!(c("/repos/acme/../acme/issues").unwrap().path(), "/repos/acme/issues");
        assert_eq!(c("/repos/./acme").unwrap().path(), "/repos/acme");
    }

    #[test]
    fn encoded_traversal_resolves_rather_than_slipping_through() {
        // %2e%2e is `..`; it must be resolved, not treated as a literal segment.
        let r = c("/repos/acme/%2e%2e/evil/issues").unwrap();
        assert_eq!(r.path(), "/repos/evil/issues");
    }

    #[test]
    fn encoded_slash_becomes_a_real_separator() {
        // If %2f were left alone, `/repos/a%2f..%2fb` would match a single-segment
        // template while the upstream saw three segments.
        let r = c("/repos/acme%2fissues").unwrap();
        assert_eq!(r.segments, vec!["repos", "acme", "issues"]);
    }

    #[test]
    fn traversal_past_root_is_rejected() {
        assert_eq!(c("/../etc/passwd").unwrap_err(), CanonError::TraversalEscapesRoot);
        assert_eq!(c("/a/../../b").unwrap_err(), CanonError::TraversalEscapesRoot);
        assert_eq!(
            c("/a/..%2f..%2fb").unwrap_err(),
            CanonError::TraversalEscapesRoot
        );
    }

    #[test]
    fn double_encoding_is_rejected_not_decoded_again() {
        // %252e decodes to %2e, which would decode again to `.`. Accepting that is the
        // classic bypass; we reject instead.
        assert_eq!(c("/repos/%252e%252e/evil").unwrap_err(), CanonError::DoubleEncoded);
        assert_eq!(c("/a/%252fb").unwrap_err(), CanonError::DoubleEncoded);
    }

    #[test]
    fn literal_percent_is_not_mistaken_for_double_encoding() {
        // `100%` is legitimate: `%/b` is not a valid escape so the second decode is a no-op.
        let r = c("/stats/100%/detail").unwrap();
        assert_eq!(r.segments, vec!["stats", "100%", "detail"]);
        // Rebuilt for the upstream, the bare % is re-encoded.
        assert_eq!(r.forward_path(), "/stats/100%25/detail");
    }

    #[test]
    fn encoded_percent_round_trips() {
        let r = c("/stats/100%25").unwrap();
        assert_eq!(r.segments, vec!["stats", "100%"]);
        assert_eq!(r.forward_path(), "/stats/100%25");
    }

    #[test]
    fn null_bytes_are_rejected() {
        assert_eq!(c("/a/%00/b").unwrap_err(), CanonError::NullByte);
    }

    #[test]
    fn trailing_slash_is_preserved() {
        assert_eq!(c("/repos/acme/").unwrap().path(), "/repos/acme/");
        assert_eq!(c("/repos/acme").unwrap().path(), "/repos/acme");
        assert_eq!(c("/").unwrap().path(), "/");
    }

    #[test]
    fn path_case_is_preserved_because_upstreams_are_case_sensitive() {
        assert_eq!(c("/Repos/AcmeCorp").unwrap().path(), "/Repos/AcmeCorp");
    }

    #[test]
    fn forward_path_is_rebuilt_not_relayed() {
        // Space must be re-encoded on the way out even though matching sees it decoded.
        let r = c("/repos/my%20repo/issues").unwrap();
        assert_eq!(r.path(), "/repos/my repo/issues");
        assert_eq!(r.forward_path(), "/repos/my%20repo/issues");
    }

    #[test]
    fn query_is_decoded_and_rebuilt() {
        let r = canonicalise("GET", "/search", Some("q=hello+world&page=2"), &[], Vec::new()).unwrap();
        assert_eq!(r.query_first("q"), Some("hello world"));
        assert_eq!(r.query_first("page"), Some("2"));
        assert_eq!(r.forward_query().unwrap(), "q=hello%20world&page=2");
    }

    #[test]
    fn duplicate_query_keys_are_retained_for_the_policy_layer() {
        let r = canonicalise("GET", "/x", Some("owner=acme&owner=evil"), &[], Vec::new()).unwrap();
        assert_eq!(r.query_count("owner"), 2);
        assert_eq!(r.query_first("owner"), Some("acme"));
    }

    #[test]
    fn client_authorization_is_stripped() {
        let h = vec![
            ("Authorization".into(), "Bearer client-token".into()),
            ("Accept".into(), "application/json".into()),
        ];
        let r = canonicalise("GET", "/x", None, &h, Vec::new()).unwrap();
        assert!(r.header("authorization").is_none());
        assert_eq!(r.header("accept"), Some("application/json"));
    }

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        let h = vec![
            ("Connection".into(), "close, X-Custom".into()),
            ("Upgrade".into(), "websocket".into()),
            ("X-Custom".into(), "value".into()),
            ("Accept".into(), "*/*".into()),
        ];
        let r = canonicalise("GET", "/x", None, &h, Vec::new()).unwrap();
        assert!(r.header("connection").is_none());
        assert!(r.header("upgrade").is_none());
        // Named in Connection, so connection-scoped for this hop.
        assert!(r.header("x-custom").is_none());
        assert_eq!(r.header("accept"), Some("*/*"));
    }

    #[test]
    fn conflicting_framing_headers_are_rejected() {
        let h = vec![
            ("Content-Length".into(), "10".into()),
            ("Transfer-Encoding".into(), "chunked".into()),
        ];
        let err = canonicalise("POST", "/x", None, &h, Vec::new()).unwrap_err();
        assert_eq!(err, CanonError::AmbiguousFraming);
    }

    #[test]
    fn duplicate_singular_headers_are_rejected() {
        let h = vec![
            ("Content-Length".into(), "10".into()),
            ("content-length".into(), "20".into()),
        ];
        let err = canonicalise("POST", "/x", None, &h, Vec::new()).unwrap_err();
        assert_eq!(err, CanonError::DuplicateSingularHeader("content-length".into()));
    }

    #[test]
    fn header_injection_via_crlf_is_rejected() {
        let h = vec![("X-Thing".into(), "a\r\nX-Injected: b".into())];
        assert_eq!(
            canonicalise("GET", "/x", None, &h, Vec::new()).unwrap_err(),
            CanonError::InvalidHeader
        );
    }

    #[test]
    fn method_is_uppercased() {
        let r = canonicalise("get", "/x", None, &[], Vec::new()).unwrap();
        assert_eq!(r.method, "GET");
    }

    #[test]
    fn unicode_is_nfc_normalised_consistently() {
        // "é" as e + combining acute must match the same template as precomposed é,
        // and must forward in the same form we matched.
        let decomposed = "/caf%C3%A9/e%CC%81";
        let r = c(decomposed).unwrap();
        let nfc: String = "café".nfc().collect();
        assert_eq!(r.segments[0], nfc);
        assert_eq!(r.segments[1], "é".nfc().collect::<String>());
    }
}

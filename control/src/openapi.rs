//! OpenAPI import: turning an upstream's published specification into policy proposals.
//!
//! A spec declares every path, method and parameter an API offers, already expressed as
//! `{param}` templates — the same shape the policy engine matches on. That gives a proxy
//! a head start on its ruleset without waiting for a learning window to observe traffic.
//!
//! # What a spec is, and what it is not
//!
//! **A specification describes what the API offers, not what this workload should be
//! allowed to do.** Those are different questions, and conflating them would invert the
//! product: GitHub's spec declares roughly a thousand operations, and importing them as
//! allow rules would produce a proxy that permits everything while appearing to have a
//! policy. So import produces *proposals* that go through the same human approval path as
//! learned candidates, nothing is selected by default, and the classifier is deliberately
//! better at flagging what to deny than at suggesting what to allow.
//!
//! # Parsing approach
//!
//! Specs are parsed as `serde_json::Value` rather than into typed structs. Real-world
//! specs deviate from the standard constantly — extra vendor fields, missing `required`,
//! `$ref` in unexpected places — and a strict typed parse fails on documents that are
//! perfectly usable for our purpose. We extract what we need and ignore the rest.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    #[error("could not parse specification as JSON or YAML: {0}")]
    Parse(String),
    #[error("document does not look like an OpenAPI or Swagger specification")]
    NotASpec,
    #[error("specification declares no paths")]
    NoPaths,
}

/// How much damage an operation could do. Used to sort and colour the review list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Risk {
    Read,
    Write,
    Destructive,
    /// Touches credentials, tokens, keys or auth configuration. These are the operations
    /// that turn a constrained agent back into an unconstrained one, so they are proposed
    /// as *deny* rules rather than offered for approval.
    CredentialAdjacent,
}

impl Risk {
    pub fn as_str(&self) -> &'static str {
        match self {
            Risk::Read => "read",
            Risk::Write => "write",
            Risk::Destructive => "destructive",
            Risk::CredentialAdjacent => "credential",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamInfo {
    pub name: String,
    pub required: bool,
    /// Enumerated values, when the spec declares them. These make excellent constraints:
    /// a reviewer can pin a parameter to a known-good subset without guessing.
    pub enum_values: Vec<String>,
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub method: String,
    /// Path template with the server prefix applied, e.g. `/v3/repos/{owner}/{repo}`.
    pub path: String,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    pub tags: Vec<String>,
    pub deprecated: bool,
    pub path_params: Vec<ParamInfo>,
    pub query_params: Vec<ParamInfo>,
    /// OAuth scopes the operation declares, if any.
    pub scopes: Vec<String>,
    pub risk: Risk,
    /// Reasons this operation cannot be turned into a rule as written. Non-empty means
    /// it is shown but not selectable.
    pub issues: Vec<String>,
}

impl Operation {
    pub fn is_selectable(&self) -> bool {
        self.issues.is_empty() && self.risk != Risk::CredentialAdjacent
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Spec {
    pub title: String,
    pub version: String,
    pub format: String,
    /// Path prefix from `servers[0].url` (3.x) or `basePath` (2.0), if any.
    pub server_prefix: String,
    pub operations: Vec<Operation>,
    /// Problems worth showing the operator before they act on the import.
    pub warnings: Vec<String>,
}

/// Substrings that mark a path or operation as credential-adjacent.
///
/// Deliberately broad: a false positive costs a reviewer one glance, while a false
/// negative offers an agent a route to a credential the proxy exists to withhold.
const CREDENTIAL_SUBSTRINGS: &[&str] = &[
    "secret",
    "credential",
    "token",
    "password",
    "passwd",
    "apikey",
    "api-key",
    "api_key",
    "oauth",
    "saml",
    "ssh-key",
    "ssh_key",
    "sshkey",
    "gpg",
    "deploy-key",
    "deploy_key",
    "private-key",
    "private_key",
    "signing",
    "keystore",
    "authorization",
    "authorisation",
    "mfa",
    "totp",
    "recovery-code",
];

/// Words that mark a credential endpoint but are too common as substrings to match that
/// way — `key` appears in `monkey`, `auth` in `author`. Matched against whole path
/// segments instead, which keeps `/user/keys` flagged without flagging `/monkeys`.
///
/// The noise trade-off matters: a classifier that cries wolf trains reviewers to ignore
/// it, which is worse than one that occasionally misses.
const CREDENTIAL_SEGMENTS: &[&str] = &[
    "key",
    "keys",
    "auth",
    "session",
    "sessions",
    "cert",
    "certs",
    "certificate",
    "certificates",
];

fn looks_credential_adjacent(path: &str, op_id: Option<&str>, tags: &[String]) -> bool {
    let hay = format!(
        "{} {} {}",
        path.to_ascii_lowercase(),
        op_id.unwrap_or("").to_ascii_lowercase(),
        tags.join(" ").to_ascii_lowercase()
    );
    if CREDENTIAL_SUBSTRINGS.iter().any(|m| hay.contains(m)) {
        return true;
    }
    path.to_ascii_lowercase()
        .split('/')
        .any(|seg| CREDENTIAL_SEGMENTS.contains(&seg))
}

fn classify(method: &str, path: &str, op_id: Option<&str>, tags: &[String]) -> Risk {
    if looks_credential_adjacent(path, op_id, tags) {
        return Risk::CredentialAdjacent;
    }
    match method {
        "DELETE" => Risk::Destructive,
        "POST" | "PUT" | "PATCH" => Risk::Write,
        _ => Risk::Read,
    }
}

/// Resolve a local `#/...` JSON pointer. Remote refs are not followed: fetching whatever
/// a spec points at would hand the control plane an arbitrary-fetch primitive.
fn resolve_ref<'a>(root: &'a serde_json::Value, node: &'a serde_json::Value) -> &'a serde_json::Value {
    let mut current = node;
    // Bounded so a self-referential spec cannot spin here.
    for _ in 0..16 {
        let Some(r) = current.get("$ref").and_then(|v| v.as_str()) else {
            return current;
        };
        let Some(rest) = r.strip_prefix("#/") else {
            return current;
        };
        let mut target = root;
        for seg in rest.split('/') {
            let seg = seg.replace("~1", "/").replace("~0", "~");
            match target.get(&seg) {
                Some(next) => target = next,
                None => return current,
            }
        }
        current = target;
    }
    current
}

fn string_list(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_param(root: &serde_json::Value, raw: &serde_json::Value) -> Option<(String, ParamInfo)> {
    let p = resolve_ref(root, raw);
    let name = p.get("name")?.as_str()?.to_string();
    let location = p.get("in")?.as_str()?.to_string();
    let required = p.get("required").and_then(|r| r.as_bool()).unwrap_or(false);

    // 3.x nests constraints under `schema`; 2.0 puts them directly on the parameter.
    let schema = p.get("schema").map(|s| resolve_ref(root, s)).unwrap_or(p);
    let enum_values: Vec<String> = schema
        .get("enum")
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    let pattern = schema
        .get("pattern")
        .and_then(|p| p.as_str())
        .map(String::from);

    Some((
        location,
        ParamInfo { name, required, enum_values, pattern },
    ))
}

/// The path component of a server URL, e.g. `https://api.example.com/v3` → `/v3`.
fn server_prefix_from_url(url: &str) -> String {
    let after_scheme = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    match after_scheme.find('/') {
        Some(i) => after_scheme[i..].trim_end_matches('/').to_string(),
        None => String::new(),
    }
}

/// Segments must be wholly literal or wholly `{param}`; the policy engine rejects
/// anything else, so we catch it here rather than at policy assembly.
fn path_issues(path: &str) -> Vec<String> {
    let mut issues = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        let has_brace = seg.contains('{') || seg.contains('}');
        // A whole-segment parameter is `{name}` with no further braces inside. Checking
        // only the first and last character would accept `{id}.{format}`, which is two
        // parameters and a literal dot sharing one segment.
        let whole_param = seg.starts_with('{')
            && seg.ends_with('}')
            && seg.len() > 2
            && !seg[1..seg.len() - 1].contains(['{', '}']);
        if has_brace && !whole_param {
            issues.push(format!(
                "segment `{seg}` mixes literal text with a parameter, which the policy \
                 engine cannot express"
            ));
        }
    }
    if !path.starts_with('/') {
        issues.push("path does not start with `/`".to_string());
    }
    issues
}

/// Parse an OpenAPI 3.x or Swagger 2.0 document supplied as JSON or YAML.
pub fn parse(text: &str) -> Result<Spec, SpecError> {
    let root: serde_json::Value = if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(|e| SpecError::Parse(e.to_string()))?
    } else {
        serde_yaml_ng::from_str(text).map_err(|e| SpecError::Parse(e.to_string()))?
    };

    let mut warnings = Vec::new();

    let format = if let Some(v) = root.get("openapi").and_then(|v| v.as_str()) {
        format!("OpenAPI {v}")
    } else if let Some(v) = root.get("swagger").and_then(|v| v.as_str()) {
        format!("Swagger {v}")
    } else {
        return Err(SpecError::NotASpec);
    };

    let title = root
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(|t| t.as_str())
        .unwrap_or("(untitled)")
        .to_string();
    let version = root
        .get("info")
        .and_then(|i| i.get("version"))
        .and_then(|t| t.as_str())
        .unwrap_or("(no version)")
        .to_string();

    // Server prefix: 3.x uses servers[], 2.0 uses basePath.
    let servers = root.get("servers").and_then(|s| s.as_array());
    let server_prefix = if let Some(list) = servers {
        if list.len() > 1 {
            warnings.push(format!(
                "specification declares {} servers; the first was used for the path prefix. \
                 Check it matches this proxy's upstream URL.",
                list.len()
            ));
        }
        list.first()
            .and_then(|s| s.get("url"))
            .and_then(|u| u.as_str())
            .map(server_prefix_from_url)
            .unwrap_or_default()
    } else {
        root.get("basePath")
            .and_then(|b| b.as_str())
            .map(|b| b.trim_end_matches('/').to_string())
            .unwrap_or_default()
    };

    let paths = root
        .get("paths")
        .and_then(|p| p.as_object())
        .ok_or(SpecError::NoPaths)?;

    let mut operations = Vec::new();
    const METHODS: &[&str] = &["get", "put", "post", "delete", "patch", "head", "options"];

    for (raw_path, item_raw) in paths {
        let item = resolve_ref(&root, item_raw);

        // Parameters may be declared once for the whole path item.
        let shared: Vec<&serde_json::Value> = item
            .get("parameters")
            .and_then(|p| p.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default();

        for method in METHODS {
            let Some(op) = item.get(*method) else { continue };
            let op = resolve_ref(&root, op);

            let operation_id = op
                .get("operationId")
                .and_then(|v| v.as_str())
                .map(String::from);
            let summary = op
                .get("summary")
                .and_then(|v| v.as_str())
                .map(String::from);
            let tags = string_list(op.get("tags"));
            let deprecated = op
                .get("deprecated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let mut path_params = Vec::new();
            let mut query_params = Vec::new();
            let own: Vec<&serde_json::Value> = op
                .get("parameters")
                .and_then(|p| p.as_array())
                .map(|a| a.iter().collect())
                .unwrap_or_default();
            for raw in shared.iter().chain(own.iter()) {
                if let Some((location, info)) = parse_param(&root, raw) {
                    match location.as_str() {
                        "path" => path_params.push(info),
                        "query" => query_params.push(info),
                        _ => {}
                    }
                }
            }

            // Security scopes, from the operation or the document default.
            let sec = op.get("security").or_else(|| root.get("security"));
            let mut scopes: BTreeSet<String> = BTreeSet::new();
            if let Some(list) = sec.and_then(|s| s.as_array()) {
                for entry in list {
                    if let Some(obj) = entry.as_object() {
                        for (_, v) in obj {
                            for s in string_list(Some(v)) {
                                scopes.insert(s);
                            }
                        }
                    }
                }
            }

            let full_path = format!("{server_prefix}{raw_path}");
            let method_upper = method.to_ascii_uppercase();
            let risk = classify(&method_upper, &full_path, operation_id.as_deref(), &tags);

            let mut issues = path_issues(&full_path);

            // A path parameter the template declares but the spec never describes is not
            // fatal, but a reviewer should know they are constraining something blind.
            let declared: BTreeSet<&str> = path_params.iter().map(|p| p.name.as_str()).collect();
            for seg in full_path.split('/') {
                if seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2 {
                    let name = &seg[1..seg.len() - 1];
                    if !declared.contains(name) {
                        issues.push(format!(
                            "path parameter `{name}` is used in the path but not described \
                             in the specification"
                        ));
                    }
                }
            }

            operations.push(Operation {
                method: method_upper,
                path: full_path,
                operation_id,
                summary,
                tags,
                deprecated,
                path_params,
                query_params,
                scopes: scopes.into_iter().collect(),
                risk,
                issues,
            });
        }
    }

    if operations.is_empty() {
        return Err(SpecError::NoPaths);
    }

    // Riskiest first: the operations a reviewer most needs to notice should not be on
    // page nine of a list sorted alphabetically.
    operations.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.method.cmp(&b.method))
    });

    let credential_count = operations
        .iter()
        .filter(|o| o.risk == Risk::CredentialAdjacent)
        .count();
    if credential_count > 0 {
        warnings.push(format!(
            "{credential_count} operation(s) touch credentials, tokens or auth \
             configuration. These are proposed as deny rules, not offered for approval."
        ));
    }
    let unusable = operations.iter().filter(|o| !o.issues.is_empty()).count();
    if unusable > 0 {
        warnings.push(format!(
            "{unusable} operation(s) cannot be expressed as policy rules as written and \
             are shown for information only."
        ));
    }

    Ok(Spec { title, version, format, server_prefix, operations, warnings })
}

/// Deny-rule path templates covering the credential-adjacent operations in a spec.
///
/// Collapsed to distinct paths: one deny rule per path covers every method on it, which
/// is what you want — there is no reason to permit `GET` on a secrets endpoint either.
pub fn suggested_deny_paths(spec: &Spec) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for op in &spec.operations {
        if op.risk == Risk::CredentialAdjacent && op.issues.is_empty() {
            seen.insert(op.path.clone());
        }
    }
    seen.into_iter().collect()
}

/// Warn when the spec's declared server prefix disagrees with the proxy's upstream URL.
///
/// This is the import's most likely silent failure: the proxy forwards paths relative to
/// its upstream base URL, so a spec whose paths already carry `/v3` will produce rules
/// matching `/v3/...` against requests that arrive as `/...`, and every rule will
/// quietly fail to match.
pub fn prefix_mismatch(spec: &Spec, upstream_base_url: &str) -> Option<String> {
    let upstream_path = server_prefix_from_url(upstream_base_url);
    if spec.server_prefix == upstream_path {
        return None;
    }
    Some(format!(
        "The specification's server path is `{}` but this proxy's upstream URL path is \
         `{}`. Imported rules will be written with the specification's prefix and will \
         not match traffic unless the two agree.",
        if spec.server_prefix.is_empty() { "(none)" } else { &spec.server_prefix },
        if upstream_path.is_empty() { "(none)" } else { &upstream_path },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"
openapi: 3.0.3
info:
  title: Example API
  version: "1.4"
servers:
  - url: https://api.example.com/v3
components:
  parameters:
    Owner:
      name: owner
      in: path
      required: true
      schema:
        type: string
        enum: [acme-corp, globex]
paths:
  /repos/{owner}/{repo}/issues:
    parameters:
      - $ref: '#/components/parameters/Owner'
    get:
      operationId: listIssues
      summary: List repository issues
      tags: [issues]
      parameters:
        - name: repo
          in: path
          required: true
          schema: { type: string }
        - name: state
          in: query
          schema: { type: string, enum: [open, closed, all] }
      security:
        - oauth: [repo:read]
    post:
      operationId: createIssue
      tags: [issues]
      parameters:
        - name: repo
          in: path
          required: true
          schema: { type: string }
  /repos/{owner}/{repo}/issues/{number}:
    delete:
      operationId: deleteIssue
      parameters:
        - name: owner
          in: path
        - name: repo
          in: path
        - name: number
          in: path
  /repos/{owner}/{repo}/actions/secrets/{secret_name}:
    put:
      operationId: createOrUpdateRepoSecret
      tags: [actions]
      parameters:
        - name: owner
          in: path
        - name: repo
          in: path
        - name: secret_name
          in: path
  /files/{id}.{format}:
    get:
      operationId: getFile
      parameters:
        - name: id
          in: path
        - name: format
          in: path
  /legacy/thing:
    get:
      operationId: legacyThing
      deprecated: true
"#;

    fn spec() -> Spec {
        parse(SPEC).unwrap()
    }

    fn op<'a>(s: &'a Spec, id: &str) -> &'a Operation {
        s.operations
            .iter()
            .find(|o| o.operation_id.as_deref() == Some(id))
            .unwrap_or_else(|| panic!("no operation {id}"))
    }

    #[test]
    fn parses_metadata_and_server_prefix() {
        let s = spec();
        assert_eq!(s.title, "Example API");
        assert_eq!(s.version, "1.4");
        assert_eq!(s.format, "OpenAPI 3.0.3");
        assert_eq!(s.server_prefix, "/v3");
    }

    #[test]
    fn server_prefix_is_applied_to_paths() {
        // The prefix has to be applied or every imported rule silently fails to match.
        let s = spec();
        assert_eq!(op(&s, "listIssues").path, "/v3/repos/{owner}/{repo}/issues");
    }

    #[test]
    fn extracts_operations_for_every_method() {
        let s = spec();
        assert_eq!(op(&s, "listIssues").method, "GET");
        assert_eq!(op(&s, "createIssue").method, "POST");
        assert_eq!(op(&s, "deleteIssue").method, "DELETE");
    }

    #[test]
    fn resolves_local_refs_for_shared_parameters() {
        // `owner` comes from components via $ref and is declared at path-item level.
        let s = spec();
        let o = op(&s, "listIssues");
        let owner = o.path_params.iter().find(|p| p.name == "owner").unwrap();
        assert!(owner.required);
        assert_eq!(owner.enum_values, vec!["acme-corp", "globex"]);
    }

    #[test]
    fn enum_values_are_captured_as_constraint_candidates() {
        let s = spec();
        let o = op(&s, "listIssues");
        let state = o.query_params.iter().find(|p| p.name == "state").unwrap();
        assert_eq!(state.enum_values, vec!["open", "closed", "all"]);
    }

    #[test]
    fn security_scopes_are_captured() {
        let s = spec();
        assert_eq!(op(&s, "listIssues").scopes, vec!["repo:read"]);
    }

    #[test]
    fn methods_are_classified_by_what_they_can_break() {
        let s = spec();
        assert_eq!(op(&s, "listIssues").risk, Risk::Read);
        assert_eq!(op(&s, "createIssue").risk, Risk::Write);
        assert_eq!(op(&s, "deleteIssue").risk, Risk::Destructive);
    }

    #[test]
    fn credential_endpoints_are_flagged_regardless_of_method() {
        // A PUT to a secrets path is not merely a "write" — it is the category of
        // operation that hands an agent the keys the proxy exists to withhold.
        let s = spec();
        let o = op(&s, "createOrUpdateRepoSecret");
        assert_eq!(o.risk, Risk::CredentialAdjacent);
        assert!(!o.is_selectable(), "credential operations must not be approvable");
    }

    #[test]
    fn credential_detection_covers_common_shapes() {
        for p in [
            "/user/keys",
            "/orgs/{org}/actions/secrets",
            "/oauth/token",
            "/users/{id}/password",
            "/settings/api_key",
            "/auth/session",
        ] {
            assert!(
                looks_credential_adjacent(p, None, &[]),
                "{p} should be flagged as credential-adjacent"
            );
        }
        for p in ["/repos/{owner}/{repo}/issues", "/users/{id}/profile"] {
            assert!(!looks_credential_adjacent(p, None, &[]), "{p} false positive");
        }
    }

    #[test]
    fn ambiguous_words_are_matched_per_segment_not_as_substrings() {
        // `/user/keys` must be flagged, but a classifier that matches `key` anywhere
        // would also flag `/monkeys` and `/authors` — noise that trains reviewers to
        // ignore the flag entirely.
        assert!(looks_credential_adjacent("/user/keys", None, &[]));
        assert!(looks_credential_adjacent("/auth/callback", None, &[]));
        assert!(!looks_credential_adjacent("/zoo/monkeys/{id}", None, &[]));
        assert!(!looks_credential_adjacent("/books/{isbn}/authors", None, &[]));
        assert!(!looks_credential_adjacent("/keywords/{q}", None, &[]));
    }

    #[test]
    fn a_segment_with_two_parameters_is_rejected_as_mixed() {
        // `{id}.{format}` starts with `{` and ends with `}` but is not one parameter.
        let issues = path_issues("/files/{id}.{format}");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("mixes literal text"));
        assert!(path_issues("/files/{id}").is_empty());
    }

    #[test]
    fn operation_id_and_tags_also_trigger_credential_detection() {
        assert!(looks_credential_adjacent("/x/y", Some("rotateSigningKey"), &[]));
        assert!(looks_credential_adjacent("/x/y", None, &["oauth".to_string()]));
    }

    #[test]
    fn paths_the_policy_engine_cannot_express_are_flagged_not_silently_dropped() {
        let s = spec();
        let o = op(&s, "getFile");
        assert!(!o.issues.is_empty());
        assert!(o.issues[0].contains("mixes literal text"));
        assert!(!o.is_selectable());
    }

    #[test]
    fn undescribed_path_parameters_are_flagged() {
        // `secret_name` is described, so this operation's issue list is about nothing
        // else; construct a spec where a parameter is missing to check the message.
        let s = parse(
            r#"
openapi: 3.0.0
info: { title: T, version: "1" }
paths:
  /a/{missing}:
    get:
      operationId: getA
"#,
        )
        .unwrap();
        let o = op(&s, "getA");
        assert!(o.issues.iter().any(|i| i.contains("not described")));
    }

    #[test]
    fn deprecated_operations_are_marked() {
        let s = spec();
        assert!(op(&s, "legacyThing").deprecated);
    }

    #[test]
    fn riskiest_operations_sort_first() {
        let s = spec();
        assert_eq!(s.operations[0].risk, Risk::CredentialAdjacent);
    }

    #[test]
    fn credential_paths_are_offered_as_deny_rules() {
        let s = spec();
        let denies = suggested_deny_paths(&s);
        assert_eq!(denies, vec!["/v3/repos/{owner}/{repo}/actions/secrets/{secret_name}"]);
    }

    #[test]
    fn warnings_surface_the_counts_that_matter() {
        let s = spec();
        assert!(s.warnings.iter().any(|w| w.contains("touch credentials")));
        assert!(s.warnings.iter().any(|w| w.contains("cannot be expressed")));
    }

    #[test]
    fn swagger_2_documents_are_supported() {
        let s = parse(
            r#"
swagger: "2.0"
info: { title: Old API, version: "2" }
basePath: /api/v2
paths:
  /things/{id}:
    get:
      operationId: getThing
      parameters:
        - name: id
          in: path
          required: true
          type: string
          enum: [a, b]
"#,
        )
        .unwrap();
        assert_eq!(s.format, "Swagger 2.0");
        assert_eq!(s.server_prefix, "/api/v2");
        let o = op(&s, "getThing");
        assert_eq!(o.path, "/api/v2/things/{id}");
        // 2.0 puts constraints directly on the parameter rather than under `schema`.
        assert_eq!(o.path_params[0].enum_values, vec!["a", "b"]);
    }

    #[test]
    fn json_specs_are_supported() {
        let s = parse(
            r#"{"openapi":"3.1.0","info":{"title":"J","version":"1"},
                 "paths":{"/x":{"get":{"operationId":"getX"}}}}"#,
        )
        .unwrap();
        assert_eq!(s.title, "J");
        assert_eq!(op(&s, "getX").path, "/x");
    }

    #[test]
    fn a_prefix_mismatch_with_the_upstream_url_is_reported() {
        let s = spec(); // server prefix /v3
        assert!(prefix_mismatch(&s, "https://api.example.com").is_some());
        assert!(prefix_mismatch(&s, "https://api.example.com/v3").is_none());
    }

    #[test]
    fn multiple_servers_produce_a_warning() {
        let s = parse(
            r#"
openapi: 3.0.0
info: { title: T, version: "1" }
servers:
  - url: https://a.example.com/v1
  - url: https://b.example.com/v2
paths:
  /x: { get: { operationId: getX } }
"#,
        )
        .unwrap();
        assert!(s.warnings.iter().any(|w| w.contains("declares 2 servers")));
        assert_eq!(s.server_prefix, "/v1");
    }

    #[test]
    fn nonsense_input_is_rejected_clearly() {
        assert!(matches!(parse("just a string"), Err(SpecError::NotASpec) | Err(SpecError::Parse(_))));
        assert!(matches!(
            parse(r#"{"openapi":"3.0.0","info":{"title":"T","version":"1"}}"#),
            Err(SpecError::NoPaths)
        ));
    }

    #[test]
    fn a_self_referential_ref_does_not_hang() {
        // Bounded resolution: a spec that points at itself must not spin.
        let s = parse(
            r##"{"openapi":"3.0.0","info":{"title":"T","version":"1"},
                "components":{"parameters":{"Loop":{"$ref":"#/components/parameters/Loop"}}},
                "paths":{"/x":{"get":{"operationId":"getX",
                  "parameters":[{"$ref":"#/components/parameters/Loop"}]}}}}"##,
        )
        .unwrap();
        assert_eq!(op(&s, "getX").path, "/x");
    }

    #[test]
    fn remote_refs_are_not_followed() {
        // Following them would give the control plane an arbitrary-fetch primitive.
        let s = parse(
            r#"{"openapi":"3.0.0","info":{"title":"T","version":"1"},
                "paths":{"/x":{"get":{"operationId":"getX",
                  "parameters":[{"$ref":"https://evil.example.com/p.json"}]}}}}"#,
        )
        .unwrap();
        // The parameter is unresolvable, so it is simply absent rather than fetched.
        assert!(op(&s, "getX").path_params.is_empty());
    }
}

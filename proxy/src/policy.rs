//! Policy model and evaluation (architecture doc section 8).
//!
//! Deny-by-default. A request is permitted only by an explicit matching allow rule with
//! no matching deny rule; deny takes precedence. Evaluation runs against the canonical
//! request form, never against raw input.

use crate::canon::CanonicalRequest;
use regex::Regex;
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Permissive about paths; deny rules and host binding still enforced.
    Learn,
    /// Evaluate fully, record would-be denials, block nothing.
    DryRun,
    /// Denials are enforced.
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Deny,
    /// Permitted, but policy would have denied under `enforce`.
    WouldDeny,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to parse policy: {0}")]
    Parse(String),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

/// A regex constraint, compiled at policy load so a bad pattern fails closed at startup
/// rather than at request time. Patterns are anchored: an unanchored authorisation
/// pattern almost always permits more than its author intended.
#[derive(Debug, Clone)]
pub struct AnchoredRegex {
    pattern: String,
    re: Regex,
}

impl AnchoredRegex {
    pub fn new(pattern: &str) -> Result<Self, PolicyError> {
        let anchored = format!("^(?:{pattern})$");
        let re = Regex::new(&anchored)
            .map_err(|e| PolicyError::Invalid(format!("bad regex `{pattern}`: {e}")))?;
        Ok(Self { pattern: pattern.to_string(), re })
    }
    pub fn is_match(&self, s: &str) -> bool {
        self.re.is_match(s)
    }

    /// The pattern as written by the policy author, for display and diffing.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
}

impl<'de> Deserialize<'de> for AnchoredRegex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        AnchoredRegex::new(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValueConstraint {
    pub equals: Option<String>,
    #[serde(rename = "in")]
    pub in_: Option<Vec<String>>,
    pub matches: Option<AnchoredRegex>,
}

impl ValueConstraint {
    fn permits(&self, value: &str) -> bool {
        if let Some(e) = &self.equals {
            if e != value {
                return false;
            }
        }
        if let Some(list) = &self.in_ {
            if !list.iter().any(|v| v == value) {
                return false;
            }
        }
        if let Some(re) = &self.matches {
            if !re.is_match(value) {
                return false;
            }
        }
        true
    }

    fn is_empty(&self) -> bool {
        self.equals.is_none() && self.in_.is_none() && self.matches.is_none()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BodySize {
    pub max_bytes: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Constraints {
    #[serde(default)]
    pub path_params: HashMap<String, ValueConstraint>,
    #[serde(default)]
    pub query_params: HashMap<String, ValueConstraint>,
    pub body_size: Option<BodySize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimit {
    pub requests: u32,
    /// Window as a duration string: `1s`, `30s`, `1m`, `1h`.
    pub per: String,
}

impl RateLimit {
    pub fn window_secs(&self) -> Result<u64, PolicyError> {
        let s = self.per.trim();
        let (num, unit) = s.split_at(
            s.find(|c: char| c.is_alphabetic())
                .ok_or_else(|| PolicyError::Invalid(format!("bad duration `{s}`")))?,
        );
        let n: u64 = num
            .parse()
            .map_err(|_| PolicyError::Invalid(format!("bad duration `{s}`")))?;
        let mult = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            _ => return Err(PolicyError::Invalid(format!("unknown duration unit `{unit}`"))),
        };
        Ok(n * mult)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectMatch {
    #[serde(rename = "clientCertCN")]
    pub client_cert_cn: Option<String>,
    /// Identifier of a proxy-issued token (never the token itself).
    pub token_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Subject {
    pub id: String,
    #[serde(rename = "match")]
    pub match_: SubjectMatch,
}

/// One segment of a path template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Literal(String),
    /// `{name}` — matches exactly one segment and captures it.
    Param(String),
    /// `*` — matches exactly one segment, no capture.
    Any,
    /// `**` — matches zero or more segments.
    AnyDeep,
}

#[derive(Debug, Clone)]
pub struct PathTemplate {
    raw: String,
    segs: Vec<Seg>,
}

impl PathTemplate {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let mut segs = Vec::new();
        for s in raw.split('/') {
            if s.is_empty() {
                continue;
            }
            let seg = if s == "**" {
                Seg::AnyDeep
            } else if s == "*" {
                Seg::Any
            } else if s.starts_with('{') && s.ends_with('}') && s.len() > 2 {
                Seg::Param(s[1..s.len() - 1].to_string())
            } else if s.contains('{') || s.contains('}') {
                return Err(PolicyError::Invalid(format!(
                    "path template segment `{s}` mixes literal and parameter; \
                     a parameter must occupy a whole segment"
                )));
            } else {
                Seg::Literal(s.to_string())
            };
            segs.push(seg);
        }
        Ok(Self { raw: raw.to_string(), segs })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Attempt to match path segments, returning captured parameters.
    pub fn match_path(&self, path: &[String]) -> Option<HashMap<String, String>> {
        let mut caps = HashMap::new();
        if Self::walk(&self.segs, path, &mut caps) {
            Some(caps)
        } else {
            None
        }
    }

    fn walk(tmpl: &[Seg], path: &[String], caps: &mut HashMap<String, String>) -> bool {
        match tmpl.first() {
            None => path.is_empty(),
            Some(Seg::Literal(l)) => match path.first() {
                Some(p) if p == l => Self::walk(&tmpl[1..], &path[1..], caps),
                _ => false,
            },
            Some(Seg::Any) => {
                if path.is_empty() {
                    false
                } else {
                    Self::walk(&tmpl[1..], &path[1..], caps)
                }
            }
            Some(Seg::Param(name)) => match path.first() {
                Some(p) => {
                    // Clone-and-commit so a failed branch cannot leave a stale capture
                    // behind for a later branch to read.
                    let mut trial = caps.clone();
                    trial.insert(name.clone(), p.clone());
                    if Self::walk(&tmpl[1..], &path[1..], &mut trial) {
                        *caps = trial;
                        true
                    } else {
                        false
                    }
                }
                None => false,
            },
            Some(Seg::AnyDeep) => {
                for take in 0..=path.len() {
                    let mut trial = caps.clone();
                    if Self::walk(&tmpl[1..], &path[take..], &mut trial) {
                        *caps = trial;
                        return true;
                    }
                }
                false
            }
        }
    }
}

impl<'de> Deserialize<'de> for PathTemplate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PathTemplate::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// Subject ids, or `["*"]` for any authenticated subject.
    #[serde(default = "any_subject")]
    pub subjects: Vec<String>,
    /// Absent means any method.
    pub methods: Option<Vec<String>>,
    pub paths: Vec<PathTemplate>,
    #[serde(default)]
    pub constraints: Constraints,
    pub rate_limit: Option<RateLimit>,
    pub action: Action,
}

fn any_subject() -> Vec<String> {
    vec!["*".to_string()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    pub proxy: String,
    pub version: u64,
    pub mode: Mode,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Spec {
    #[serde(default = "default_deny")]
    pub default_action: Action,
    #[serde(default)]
    pub subjects: Vec<Subject>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

fn default_deny() -> Action {
    Action::Deny
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub spec: Spec,
}

/// Why a request was denied. Kept out of client-facing responses (section 16.8) and
/// recorded in the tenant's audit log instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    NoMatchingAllowRule,
    ExplicitDenyRule(String),
    ConstraintFailed { rule: String, detail: String },
    UnknownSubject,
    DefaultDeny,
    RateLimited(String),
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub outcome: Outcome,
    pub rule_id: Option<String>,
    pub matched_template: Option<String>,
    pub path_params: HashMap<String, String>,
    pub reason: Option<DenyReason>,
}

impl Policy {
    pub fn from_yaml(s: &str) -> Result<Self, PolicyError> {
        let p: Policy =
            serde_yaml_ng::from_str(s).map_err(|e| PolicyError::Parse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), PolicyError> {
        if self.kind != "Policy" {
            return Err(PolicyError::Invalid(format!("unexpected kind `{}`", self.kind)));
        }
        if !self.api_version.starts_with("proxy.policy/") {
            return Err(PolicyError::Invalid(format!(
                "unsupported apiVersion `{}`",
                self.api_version
            )));
        }
        let mut seen = std::collections::HashSet::new();
        for r in &self.spec.rules {
            if !seen.insert(&r.id) {
                return Err(PolicyError::Invalid(format!("duplicate rule id `{}`", r.id)));
            }
            for s in &r.subjects {
                if s != "*" && !self.spec.subjects.iter().any(|sub| &sub.id == s) {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{}` references unknown subject `{}`",
                        r.id, s
                    )));
                }
            }
            if let Some(rl) = &r.rate_limit {
                rl.window_secs()?;
            }
            for c in r.constraints.path_params.values() {
                if c.is_empty() {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{}` has a path parameter constraint with no conditions",
                        r.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Non-fatal warnings surfaced to the policy author.
    ///
    /// The most important one: an allow rule whose leading path parameters are
    /// unconstrained. `/repos/{owner}/{repo}/issues` without an `owner` constraint
    /// permits reading issues from *any* repository, which is almost never the intent.
    pub fn lint(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.spec.rules {
            if r.action != Action::Allow {
                continue;
            }
            for t in &r.paths {
                for (i, seg) in t.segs.iter().enumerate() {
                    if let Seg::Param(name) = seg {
                        if i < 2 && !r.constraints.path_params.contains_key(name) {
                            out.push(format!(
                                "rule `{}`: path parameter `{{{}}}` in `{}` is unconstrained \
                                 and appears early in the path; this likely permits far more \
                                 than intended",
                                r.id, name, t.raw
                            ));
                        }
                    }
                    if matches!(seg, Seg::AnyDeep) {
                        out.push(format!(
                            "rule `{}`: allow rule uses `**` in `{}`; deep wildcards in allow \
                             rules are broad by nature",
                            r.id, t.raw
                        ));
                    }
                }
            }
        }
        out
    }

    fn subject_id_for(&self, identity: &ClientIdentity) -> Option<&str> {
        self.spec
            .subjects
            .iter()
            .find(|s| match identity {
                ClientIdentity::CertCn(cn) => s.match_.client_cert_cn.as_deref() == Some(cn),
                ClientIdentity::TokenId(tid) => s.match_.token_id.as_deref() == Some(tid),
            })
            .map(|s| s.id.as_str())
    }

    fn rule_applies_to(rule: &Rule, subject_id: &str) -> bool {
        rule.subjects.iter().any(|s| s == "*" || s == subject_id)
    }

    fn method_matches(rule: &Rule, method: &str) -> bool {
        match &rule.methods {
            None => true,
            Some(ms) => ms.iter().any(|m| m.eq_ignore_ascii_case(method)),
        }
    }

    /// Check constraints. Returns `Err(detail)` describing the first failure.
    fn check_constraints(
        rule: &Rule,
        req: &CanonicalRequest,
        params: &HashMap<String, String>,
    ) -> Result<(), String> {
        for (name, c) in &rule.constraints.path_params {
            match params.get(name) {
                None => {
                    return Err(format!(
                        "constraint references path parameter `{name}` not present in template"
                    ))
                }
                Some(v) if !c.permits(v) => {
                    return Err(format!("path parameter `{name}` value not permitted"))
                }
                _ => {}
            }
        }
        for (name, c) in &rule.constraints.query_params {
            // A constrained key appearing twice is ambiguous: upstreams disagree on which
            // wins, so we refuse rather than pick one and hope it matches the upstream.
            if req.query_count(name) > 1 {
                return Err(format!("query parameter `{name}` appears more than once"));
            }
            match req.query_first(name) {
                None => return Err(format!("required query parameter `{name}` absent")),
                Some(v) if !c.permits(v) => {
                    return Err(format!("query parameter `{name}` value not permitted"))
                }
                _ => {}
            }
        }
        if let Some(bs) = &rule.constraints.body_size {
            if req.body.len() > bs.max_bytes {
                return Err(format!(
                    "body is {} bytes, limit is {}",
                    req.body.len(),
                    bs.max_bytes
                ));
            }
        }
        Ok(())
    }

    /// Evaluate a request without applying mode. Deny rules take precedence.
    pub fn evaluate(&self, req: &CanonicalRequest, identity: &ClientIdentity) -> Decision {
        let Some(subject_id) = self.subject_id_for(identity) else {
            return Decision {
                outcome: Outcome::Deny,
                rule_id: None,
                matched_template: None,
                path_params: HashMap::new(),
                reason: Some(DenyReason::UnknownSubject),
            };
        };

        let path = req.segments.clone();

        // Deny rules first, unconditionally.
        for rule in self.spec.rules.iter().filter(|r| r.action == Action::Deny) {
            if !Self::rule_applies_to(rule, subject_id) || !Self::method_matches(rule, &req.method)
            {
                continue;
            }
            for t in &rule.paths {
                if let Some(params) = t.match_path(&path) {
                    // A deny rule with constraints denies only when they hold; a deny rule
                    // without constraints denies on path match alone.
                    if Self::check_constraints(rule, req, &params).is_ok() {
                        return Decision {
                            outcome: Outcome::Deny,
                            rule_id: Some(rule.id.clone()),
                            matched_template: Some(t.as_str().to_string()),
                            path_params: params,
                            reason: Some(DenyReason::ExplicitDenyRule(rule.id.clone())),
                        };
                    }
                }
            }
        }

        // Then allow rules.
        let mut last_constraint_failure: Option<DenyReason> = None;
        for rule in self.spec.rules.iter().filter(|r| r.action == Action::Allow) {
            if !Self::rule_applies_to(rule, subject_id) || !Self::method_matches(rule, &req.method)
            {
                continue;
            }
            for t in &rule.paths {
                if let Some(params) = t.match_path(&path) {
                    match Self::check_constraints(rule, req, &params) {
                        Ok(()) => {
                            return Decision {
                                outcome: Outcome::Allow,
                                rule_id: Some(rule.id.clone()),
                                matched_template: Some(t.as_str().to_string()),
                                path_params: params,
                                reason: None,
                            }
                        }
                        Err(detail) => {
                            last_constraint_failure = Some(DenyReason::ConstraintFailed {
                                rule: rule.id.clone(),
                                detail,
                            });
                        }
                    }
                }
            }
        }

        Decision {
            outcome: Outcome::Deny,
            rule_id: None,
            matched_template: None,
            path_params: HashMap::new(),
            reason: Some(last_constraint_failure.unwrap_or(match self.spec.default_action {
                Action::Deny => DenyReason::NoMatchingAllowRule,
                Action::Allow => DenyReason::DefaultDeny,
            })),
        }
    }

    /// Evaluate and apply the policy mode (section 8.3).
    ///
    /// - `enforce`: the decision stands.
    /// - `dry-run`: denials become `WouldDeny` and the request proceeds.
    /// - `learn`: explicit deny rules are still enforced; everything else proceeds.
    pub fn decide(&self, req: &CanonicalRequest, identity: &ClientIdentity) -> Decision {
        let mut d = self.evaluate(req, identity);
        match self.metadata.mode {
            Mode::Enforce => d,
            Mode::DryRun => {
                if d.outcome == Outcome::Deny {
                    d.outcome = Outcome::WouldDeny;
                }
                d
            }
            Mode::Learn => {
                let explicit_deny =
                    matches!(d.reason, Some(DenyReason::ExplicitDenyRule(_)));
                if d.outcome == Outcome::Deny && !explicit_deny {
                    d.outcome = Outcome::WouldDeny;
                }
                d
            }
        }
    }
}

/// How the workload authenticated to the proxy. Distinct from, and worthless against,
/// the upstream credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentity {
    CertCn(String),
    TokenId(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::canonicalise;

    const POLICY: &str = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: github-prod
  version: 14
  mode: enforce
spec:
  defaultAction: deny
  subjects:
    - id: ci-agent
      match: { clientCertCN: "ci-agent.tenant-a" }
  rules:
    - id: read-issues
      subjects: [ci-agent]
      methods: [GET]
      paths:
        - "/repos/{owner}/{repo}/issues"
        - "/repos/{owner}/{repo}/issues/{number}"
      constraints:
        pathParams:
          owner: { equals: "acme-corp" }
          repo: { in: ["service-a", "service-b"] }
      action: allow
    - id: comment-on-issues
      subjects: [ci-agent]
      methods: [POST]
      paths: ["/repos/{owner}/{repo}/issues/{number}/comments"]
      constraints:
        pathParams:
          owner: { equals: "acme-corp" }
        bodySize: { maxBytes: 64 }
      action: allow
    - id: never-touch-actions-secrets
      subjects: ["*"]
      paths: ["/repos/**/actions/secrets/**"]
      action: deny
"#;

    fn policy() -> Policy {
        Policy::from_yaml(POLICY).unwrap()
    }

    fn agent() -> ClientIdentity {
        ClientIdentity::CertCn("ci-agent.tenant-a".into())
    }

    fn req(method: &str, path: &str) -> CanonicalRequest {
        canonicalise(method, path, None, &[], Vec::new()).unwrap()
    }

    fn req_body(method: &str, path: &str, body: &str) -> CanonicalRequest {
        canonicalise(method, path, None, &[], body.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn policy_parses_and_lints_clean() {
        let p = policy();
        assert_eq!(p.metadata.version, 14);
        assert_eq!(p.spec.rules.len(), 3);
        // Deep-wildcard warning fires only on allow rules; the deny rule is exempt.
        assert!(p.lint().is_empty(), "unexpected lint output: {:?}", p.lint());
    }

    #[test]
    fn permitted_request_is_allowed() {
        let d = policy().decide(&req("GET", "/repos/acme-corp/service-a/issues"), &agent());
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(d.rule_id.as_deref(), Some("read-issues"));
        assert_eq!(d.path_params["owner"], "acme-corp");
    }

    #[test]
    fn unmatched_path_is_denied_by_default() {
        let d = policy().decide(&req("GET", "/user/repos"), &agent());
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.reason, Some(DenyReason::NoMatchingAllowRule));
    }

    #[test]
    fn wrong_method_is_denied() {
        let d = policy().decide(&req("DELETE", "/repos/acme-corp/service-a/issues"), &agent());
        assert_eq!(d.outcome, Outcome::Deny);
    }

    #[test]
    fn constraint_violation_is_denied_with_a_specific_reason() {
        // Right shape, wrong owner. This is the case a naive path-only allowlist misses.
        let d = policy().decide(&req("GET", "/repos/evil-corp/service-a/issues"), &agent());
        assert_eq!(d.outcome, Outcome::Deny);
        match d.reason {
            Some(DenyReason::ConstraintFailed { ref rule, .. }) => assert_eq!(rule, "read-issues"),
            other => panic!("expected constraint failure, got {other:?}"),
        }
    }

    #[test]
    fn repo_outside_the_allowlist_is_denied() {
        let d = policy().decide(&req("GET", "/repos/acme-corp/secret-repo/issues"), &agent());
        assert_eq!(d.outcome, Outcome::Deny);
    }

    #[test]
    fn deny_rule_beats_allow_rule() {
        // Even if some allow rule matched, the secrets deny rule wins.
        let d = policy().decide(
            &req("GET", "/repos/acme-corp/service-a/actions/secrets/DEPLOY_KEY"),
            &agent(),
        );
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(
            d.reason,
            Some(DenyReason::ExplicitDenyRule("never-touch-actions-secrets".into()))
        );
    }

    #[test]
    fn unknown_subject_is_denied() {
        let d = policy().decide(
            &req("GET", "/repos/acme-corp/service-a/issues"),
            &ClientIdentity::CertCn("someone-else".into()),
        );
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.reason, Some(DenyReason::UnknownSubject));
    }

    #[test]
    fn body_size_constraint_is_enforced() {
        let ok = policy().decide(
            &req_body("POST", "/repos/acme-corp/service-a/issues/1/comments", "short"),
            &agent(),
        );
        assert_eq!(ok.outcome, Outcome::Allow);

        let big = "x".repeat(65);
        let over = policy().decide(
            &req_body("POST", "/repos/acme-corp/service-a/issues/1/comments", &big),
            &agent(),
        );
        assert_eq!(over.outcome, Outcome::Deny);
    }

    #[test]
    fn traversal_cannot_reach_a_denied_path_through_an_allowed_template() {
        // Canonicalisation resolves this to the secrets path, so the deny rule catches it.
        // Without canonicalisation before matching, `/repos/acme-corp/service-a/issues/
        // ../actions/secrets/X` would match the issues template.
        let r = req(
            "GET",
            "/repos/acme-corp/service-a/issues/../actions/secrets/DEPLOY_KEY",
        );
        assert_eq!(r.path(), "/repos/acme-corp/service-a/actions/secrets/DEPLOY_KEY");
        let d = policy().decide(&r, &agent());
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(
            d.reason,
            Some(DenyReason::ExplicitDenyRule("never-touch-actions-secrets".into()))
        );
    }

    #[test]
    fn dry_run_converts_denials_to_would_deny() {
        let mut p = policy();
        p.metadata.mode = Mode::DryRun;
        let d = p.decide(&req("GET", "/user/repos"), &agent());
        assert_eq!(d.outcome, Outcome::WouldDeny);
    }

    #[test]
    fn learn_mode_permits_unmatched_paths_but_still_enforces_deny_rules() {
        let mut p = policy();
        p.metadata.mode = Mode::Learn;

        // Unmatched path: permitted, recorded as would-deny.
        let d = p.decide(&req("GET", "/user/repos"), &agent());
        assert_eq!(d.outcome, Outcome::WouldDeny);

        // Explicit deny rule: still blocked, even while learning.
        let d = p.decide(
            &req("GET", "/repos/acme-corp/service-a/actions/secrets/KEY"),
            &agent(),
        );
        assert_eq!(d.outcome, Outcome::Deny);
    }

    #[test]
    fn deep_wildcard_matches_zero_segments() {
        let t = PathTemplate::parse("/a/**/b").unwrap();
        let segs = vec!["a".to_string(), "b".to_string()];
        assert!(t.match_path(&segs).is_some());
    }

    #[test]
    fn deep_wildcard_backtracks_correctly() {
        let t = PathTemplate::parse("/repos/**/actions/secrets/**").unwrap();
        let segs: Vec<String> = "repos/o/r/actions/secrets/NAME"
            .split('/')
            .map(String::from)
            .collect();
        assert!(t.match_path(&segs).is_some());
        let no: Vec<String> = "repos/o/r/actions/variables/NAME"
            .split('/')
            .map(String::from)
            .collect();
        assert!(t.match_path(&no).is_none());
    }

    #[test]
    fn param_captures_do_not_leak_across_failed_branches() {
        let t = PathTemplate::parse("/a/{x}/**/z/{y}").unwrap();
        let segs: Vec<String> = "a/1/m/n/z/2".split('/').map(String::from).collect();
        let caps = t.match_path(&segs).unwrap();
        assert_eq!(caps["x"], "1");
        assert_eq!(caps["y"], "2");
    }

    #[test]
    fn query_constraints_reject_duplicate_keys() {
        let yaml = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata: { proxy: p, version: 1, mode: enforce }
spec:
  subjects:
    - id: a
      match: { tokenId: "t1" }
  rules:
    - id: search
      subjects: [a]
      paths: ["/search"]
      constraints:
        queryParams:
          scope: { equals: "public" }
      action: allow
"#;
        let p = Policy::from_yaml(yaml).unwrap();
        let id = ClientIdentity::TokenId("t1".into());

        let ok = canonicalise("GET", "/search", Some("scope=public"), &[], vec![]).unwrap();
        assert_eq!(p.decide(&ok, &id).outcome, Outcome::Allow);

        // Smuggling a second value must not be resolvable in the attacker's favour.
        let dup =
            canonicalise("GET", "/search", Some("scope=public&scope=private"), &[], vec![]).unwrap();
        assert_eq!(p.decide(&dup, &id).outcome, Outcome::Deny);
    }

    #[test]
    fn unconstrained_leading_param_is_linted() {
        let yaml = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata: { proxy: p, version: 1, mode: enforce }
spec:
  subjects:
    - id: a
      match: { tokenId: "t1" }
  rules:
    - id: wide
      subjects: [a]
      paths: ["/repos/{owner}/{repo}/issues"]
      action: allow
"#;
        let p = Policy::from_yaml(yaml).unwrap();
        let warnings = p.lint();
        assert!(warnings.iter().any(|w| w.contains("owner")));
    }

    #[test]
    fn unknown_policy_fields_are_rejected_rather_than_ignored() {
        // A typo'd constraint key silently ignored is a silently missing guardrail.
        let yaml = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata: { proxy: p, version: 1, mode: enforce }
spec:
  rules:
    - id: r
      paths: ["/a"]
      action: allow
      constraint: {}
"#;
        assert!(Policy::from_yaml(yaml).is_err());
    }

    #[test]
    fn rule_referencing_unknown_subject_fails_closed_at_load() {
        let yaml = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata: { proxy: p, version: 1, mode: enforce }
spec:
  rules:
    - id: r
      subjects: [ghost]
      paths: ["/a"]
      action: allow
"#;
        assert!(Policy::from_yaml(yaml).is_err());
    }

    #[test]
    fn bad_regex_fails_at_load_not_at_request_time() {
        let yaml = r#"
apiVersion: proxy.policy/v1
kind: Policy
metadata: { proxy: p, version: 1, mode: enforce }
spec:
  rules:
    - id: r
      paths: ["/a/{x}"]
      constraints:
        pathParams:
          x: { matches: "[unclosed" }
      action: allow
"#;
        assert!(Policy::from_yaml(yaml).is_err());
    }

    #[test]
    fn regex_constraints_are_anchored() {
        let c = ValueConstraint {
            equals: None,
            in_: None,
            matches: Some(AnchoredRegex::new("service-[a-z]").unwrap()),
        };
        assert!(c.permits("service-a"));
        // Unanchored, "service-a/../../etc" would match. Anchored, it does not.
        assert!(!c.permits("service-a/../../etc"));
        assert!(!c.permits("xservice-a"));
    }
}

//! Policy lifecycle: mode transitions and candidate promotion (sections 8.3, 8.5, 12).
//!
//! Two guardrails live here, and both exist because the failure they prevent is quiet.
//!
//! **You cannot go straight from `learn` to `enforce`.** Learning mode records what
//! happened; it has no idea what *should* happen. Promoting observation directly to
//! blocking is how this class of system takes production down. `dry-run` sits between
//! them precisely so coverage gaps surface without an outage.
//!
//! **Promoting to `enforce` with outstanding would-denials requires explicit
//! acknowledgement.** The count and the affected paths are put in front of the operator
//! rather than buried, because promoting a policy that would have blocked a large share of
//! traffic should be visibly alarming.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Learn,
    DryRun,
    Enforce,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Learn => "learn",
            Mode::DryRun => "dry-run",
            Mode::Enforce => "enforce",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "learn" => Some(Mode::Learn),
            "dry-run" => Some(Mode::DryRun),
            "enforce" => Some(Mode::Enforce),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransitionError {
    #[error(
        "cannot promote straight from learn to enforce: run in dry-run first so \
         would-be denials surface before they become outages"
    )]
    MustPassThroughDryRun,
    #[error(
        "{count} request(s) would have been denied under this policy; promoting now \
         would start blocking them. Review them, then confirm explicitly to proceed."
    )]
    UnacknowledgedWouldDeny { count: i64 },
    #[error("no observations recorded yet; there is nothing to justify a promotion")]
    NoEvidence,
    #[error("already in {0}")]
    NoChange(String),
}

/// Evidence the control plane has about a proxy, gathered from its audit records.
#[derive(Debug, Clone, Default)]
pub struct PromotionEvidence {
    pub total_observations: i64,
    pub would_deny_count: i64,
}

/// A requested transition, including whether the operator has acknowledged the risk.
#[derive(Debug, Clone)]
pub struct PromotionRequest {
    pub to: Mode,
    /// Set when the operator has seen the would-deny list and chosen to proceed anyway.
    pub acknowledge_would_deny: bool,
}

/// Decide whether a mode transition may proceed.
///
/// De-escalation (towards a more permissive mode) is always allowed: an operator
/// reaching for the brake should never be blocked by a guardrail.
pub fn check_transition(
    from: Mode,
    req: &PromotionRequest,
    evidence: &PromotionEvidence,
) -> Result<(), TransitionError> {
    // Handled up front, which is what makes the same-mode arms below unreachable.
    if from == req.to {
        return Err(TransitionError::NoChange(from.as_str().to_string()));
    }

    match (from, req.to) {
        // Widening is always permitted.
        (_, Mode::Learn) | (Mode::Enforce, Mode::DryRun) => Ok(()),

        (Mode::Learn, Mode::DryRun) => {
            if evidence.total_observations == 0 {
                return Err(TransitionError::NoEvidence);
            }
            Ok(())
        }

        (Mode::Learn, Mode::Enforce) => Err(TransitionError::MustPassThroughDryRun),

        (Mode::DryRun, Mode::Enforce) => {
            if evidence.total_observations == 0 {
                return Err(TransitionError::NoEvidence);
            }
            if evidence.would_deny_count > 0 && !req.acknowledge_would_deny {
                return Err(TransitionError::UnacknowledgedWouldDeny {
                    count: evidence.would_deny_count,
                });
            }
            Ok(())
        }

        // Unreachable via the early return above, but required for exhaustiveness.
        // Returns the same answer that return would have, rather than panicking.
        // `(Learn, Learn)` is already absorbed by the `(_, Mode::Learn)` arm.
        (Mode::DryRun, Mode::DryRun) | (Mode::Enforce, Mode::Enforce) => {
            Err(TransitionError::NoChange(from.as_str().to_string()))
        }
    }
}

// --- candidate promotion ----------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ParamConstraint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    #[serde(rename = "in", skip_serializing_if = "Option::is_none")]
    pub in_: Option<Vec<String>>,
}

impl ParamConstraint {
    fn is_empty(&self) -> bool {
        self.equals.is_none() && self.in_.as_ref().is_none_or(|v| v.is_empty())
    }
}

/// A rule the reviewer has approved, ready to be written into policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedCandidate {
    pub method: String,
    pub template: String,
    #[serde(default)]
    pub path_params: BTreeMap<String, ParamConstraint>,
    #[serde(default)]
    pub subjects: Vec<String>,
}

/// The rule as it will appear in the policy document.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleDoc {
    id: String,
    subjects: Vec<String>,
    methods: Vec<String>,
    paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    constraints: Option<ConstraintsDoc>,
    action: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConstraintsDoc {
    path_params: BTreeMap<String, ParamConstraint>,
}

#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    #[error("existing policy could not be parsed: {0}")]
    BadExistingPolicy(String),
    #[error("the assembled policy is not valid: {0}")]
    AssemblyProducedInvalidPolicy(String),
    #[error("policy document has no spec.rules sequence")]
    MalformedStructure,
    #[error("rule id `{0}` already exists in this policy")]
    DuplicateRuleId(String),
    #[error("serialisation failed: {0}")]
    Serialisation(String),
}

/// Derive a stable, readable rule id from a method and path template.
pub fn rule_id_for(method: &str, template: &str) -> String {
    let cleaned: String = template
        .chars()
        .map(|c| match c {
            '/' | '{' | '}' | '.' | '_' => '-',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    let squashed = cleaned
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let base = format!("{}-{}", method.to_ascii_lowercase(), squashed);
    if base.len() > 80 {
        base[..80].trim_end_matches('-').to_string()
    } else {
        base
    }
}

/// Write approved candidates into an existing policy as allow rules, and set the
/// version and mode.
///
/// The assembled document is parsed with the *data plane's* policy parser before being
/// returned. Anything this function produces that the data plane would reject is an error
/// here rather than a proxy that refuses to start later.
pub fn apply_candidates(
    existing_yaml: &str,
    approved: &[ApprovedCandidate],
    version: u64,
    mode: Mode,
) -> Result<String, LifecycleError> {
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(existing_yaml)
        .map_err(|e| LifecycleError::BadExistingPolicy(e.to_string()))?;

    // Existing rule ids, so a second approval of the same path does not collide.
    let mut existing_ids: Vec<String> = Vec::new();
    if let Some(rules) = doc
        .get("spec")
        .and_then(|s| s.get("rules"))
        .and_then(|r| r.as_sequence())
    {
        for r in rules {
            if let Some(id) = r.get("id").and_then(|i| i.as_str()) {
                existing_ids.push(id.to_string());
            }
        }
    }

    let mut new_rules: Vec<serde_yaml_ng::Value> = Vec::new();
    for c in approved {
        let id = rule_id_for(&c.method, &c.template);
        if existing_ids.contains(&id) {
            return Err(LifecycleError::DuplicateRuleId(id));
        }
        existing_ids.push(id.clone());

        let constraints: BTreeMap<String, ParamConstraint> = c
            .path_params
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let rule = RuleDoc {
            id,
            subjects: if c.subjects.is_empty() {
                vec!["*".to_string()]
            } else {
                c.subjects.clone()
            },
            methods: vec![c.method.to_ascii_uppercase()],
            paths: vec![c.template.clone()],
            constraints: if constraints.is_empty() {
                None
            } else {
                Some(ConstraintsDoc { path_params: constraints })
            },
            action: "allow".to_string(),
        };
        new_rules.push(
            serde_yaml_ng::to_value(&rule)
                .map_err(|e| LifecycleError::Serialisation(e.to_string()))?,
        );
    }

    {
        let spec = doc
            .get_mut("spec")
            .ok_or(LifecycleError::MalformedStructure)?;
        let rules = spec
            .get_mut("rules")
            .and_then(|r| r.as_sequence_mut())
            .ok_or(LifecycleError::MalformedStructure)?;
        rules.extend(new_rules);
    }

    set_metadata(&mut doc, version, mode)?;

    let out = serde_yaml_ng::to_string(&doc)
        .map_err(|e| LifecycleError::Serialisation(e.to_string()))?;

    // The load-bearing check: validate with the same parser the data plane uses.
    api_proxy::policy::Policy::from_yaml(&out)
        .map_err(|e| LifecycleError::AssemblyProducedInvalidPolicy(e.to_string()))?;

    Ok(out)
}

/// Add deny rules covering the given path templates.
///
/// Used by specification import for credential-adjacent operations. One deny rule per
/// path covers every method on it, which is what you want: there is no version of
/// "read the secret" that is safe to permit.
pub fn apply_deny_paths(
    existing_yaml: &str,
    paths: &[String],
    version: u64,
    mode: Mode,
) -> Result<String, LifecycleError> {
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(existing_yaml)
        .map_err(|e| LifecycleError::BadExistingPolicy(e.to_string()))?;

    let mut existing_ids: Vec<String> = Vec::new();
    if let Some(rules) = doc
        .get("spec")
        .and_then(|s| s.get("rules"))
        .and_then(|r| r.as_sequence())
    {
        for r in rules {
            if let Some(id) = r.get("id").and_then(|i| i.as_str()) {
                existing_ids.push(id.to_string());
            }
        }
    }

    let mut new_rules: Vec<serde_yaml_ng::Value> = Vec::new();
    for path in paths {
        let id = format!("deny-{}", rule_id_for("", path).trim_start_matches('-'));
        // Re-importing a specification should be idempotent rather than an error: skip
        // deny rules already present instead of refusing the whole import.
        if existing_ids.contains(&id) {
            continue;
        }
        existing_ids.push(id.clone());

        let rule = RuleDoc {
            id,
            subjects: vec!["*".to_string()],
            methods: Vec::new(),
            paths: vec![path.clone()],
            constraints: None,
            action: "deny".to_string(),
        };
        let mut value = serde_yaml_ng::to_value(&rule)
            .map_err(|e| LifecycleError::Serialisation(e.to_string()))?;
        // An empty `methods` list would match nothing; absent means "any method".
        if let Some(m) = value.as_mapping_mut() {
            m.remove(serde_yaml_ng::Value::from("methods"));
        }
        new_rules.push(value);
    }

    if new_rules.is_empty() {
        return retarget(existing_yaml, version, mode);
    }

    {
        let spec = doc
            .get_mut("spec")
            .ok_or(LifecycleError::MalformedStructure)?;
        let rules = spec
            .get_mut("rules")
            .and_then(|r| r.as_sequence_mut())
            .ok_or(LifecycleError::MalformedStructure)?;
        // Deny rules are evaluated first regardless of order, but putting them at the
        // front keeps the document readable.
        let mut combined = new_rules;
        combined.extend(rules.iter().cloned());
        *rules = combined;
    }

    set_metadata(&mut doc, version, mode)?;
    let out = serde_yaml_ng::to_string(&doc)
        .map_err(|e| LifecycleError::Serialisation(e.to_string()))?;
    api_proxy::policy::Policy::from_yaml(&out)
        .map_err(|e| LifecycleError::AssemblyProducedInvalidPolicy(e.to_string()))?;
    Ok(out)
}

/// Set version and mode on an existing policy document, validating the result.
pub fn retarget(existing_yaml: &str, version: u64, mode: Mode) -> Result<String, LifecycleError> {
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(existing_yaml)
        .map_err(|e| LifecycleError::BadExistingPolicy(e.to_string()))?;
    set_metadata(&mut doc, version, mode)?;
    let out = serde_yaml_ng::to_string(&doc)
        .map_err(|e| LifecycleError::Serialisation(e.to_string()))?;
    api_proxy::policy::Policy::from_yaml(&out)
        .map_err(|e| LifecycleError::AssemblyProducedInvalidPolicy(e.to_string()))?;
    Ok(out)
}

fn set_metadata(
    doc: &mut serde_yaml_ng::Value,
    version: u64,
    mode: Mode,
) -> Result<(), LifecycleError> {
    let meta = doc
        .get_mut("metadata")
        .and_then(|m| m.as_mapping_mut())
        .ok_or(LifecycleError::MalformedStructure)?;
    meta.insert("version".into(), serde_yaml_ng::Value::from(version));
    meta.insert("mode".into(), serde_yaml_ng::Value::from(mode.as_str()));
    Ok(())
}

/// Validate and lint a policy using the data plane's own implementation.
pub fn lint(yaml: &str) -> Result<Vec<String>, String> {
    let p = api_proxy::policy::Policy::from_yaml(yaml).map_err(|e| e.to_string())?;
    Ok(p.lint())
}

/// A starter policy for a newly created proxy: deny-by-default, learning mode, and the
/// credential-adjacent deny rules that stay enforced even while learning.
pub fn starter_policy(proxy_name: &str, token_id: &str) -> String {
    format!(
        r#"apiVersion: proxy.policy/v1
kind: Policy
metadata:
  proxy: {proxy_name}
  version: 1
  mode: learn
spec:
  defaultAction: deny
  subjects:
    - id: agent
      match:
        tokenId: {token_id}
  rules:
    - id: never-touch-credential-endpoints
      subjects: ["*"]
      paths:
        - "/**/actions/secrets/**"
        - "/**/actions/variables/**"
        - "/**/oauth/token/**"
      action: deny
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(total: i64, would_deny: i64) -> PromotionEvidence {
        PromotionEvidence { total_observations: total, would_deny_count: would_deny }
    }

    fn to(m: Mode, ack: bool) -> PromotionRequest {
        PromotionRequest { to: m, acknowledge_would_deny: ack }
    }

    #[test]
    fn learn_to_dry_run_is_allowed_once_there_is_evidence() {
        assert!(check_transition(Mode::Learn, &to(Mode::DryRun, false), &evidence(50, 10)).is_ok());
    }

    #[test]
    fn promoting_with_no_observations_is_refused() {
        assert_eq!(
            check_transition(Mode::Learn, &to(Mode::DryRun, false), &evidence(0, 0)),
            Err(TransitionError::NoEvidence)
        );
    }

    #[test]
    fn learn_straight_to_enforce_is_refused() {
        // The whole point of dry-run. Even with clean evidence, skipping it is refused.
        assert_eq!(
            check_transition(Mode::Learn, &to(Mode::Enforce, true), &evidence(1000, 0)),
            Err(TransitionError::MustPassThroughDryRun)
        );
    }

    #[test]
    fn dry_run_to_enforce_is_allowed_when_nothing_would_be_denied() {
        assert!(check_transition(Mode::DryRun, &to(Mode::Enforce, false), &evidence(500, 0)).is_ok());
    }

    #[test]
    fn dry_run_to_enforce_is_refused_while_would_denials_are_outstanding() {
        assert_eq!(
            check_transition(Mode::DryRun, &to(Mode::Enforce, false), &evidence(500, 12)),
            Err(TransitionError::UnacknowledgedWouldDeny { count: 12 })
        );
    }

    #[test]
    fn dry_run_to_enforce_proceeds_once_the_operator_acknowledges() {
        assert!(check_transition(Mode::DryRun, &to(Mode::Enforce, true), &evidence(500, 12)).is_ok());
    }

    #[test]
    fn de_escalation_is_never_blocked() {
        // Reaching for the brake must always work, whatever the evidence says.
        assert!(check_transition(Mode::Enforce, &to(Mode::DryRun, false), &evidence(0, 0)).is_ok());
        assert!(check_transition(Mode::Enforce, &to(Mode::Learn, false), &evidence(0, 0)).is_ok());
        assert!(check_transition(Mode::DryRun, &to(Mode::Learn, false), &evidence(0, 0)).is_ok());
    }

    #[test]
    fn a_no_op_transition_is_rejected() {
        assert!(matches!(
            check_transition(Mode::Enforce, &to(Mode::Enforce, false), &evidence(1, 0)),
            Err(TransitionError::NoChange(_))
        ));
    }

    #[test]
    fn rule_ids_are_readable_and_stable() {
        assert_eq!(
            rule_id_for("GET", "/repos/{owner}/{repo}/issues"),
            "get-repos-owner-repo-issues"
        );
        assert_eq!(rule_id_for("POST", "/users/{user_id}"), "post-users-user-id");
        // Same inputs, same id.
        assert_eq!(
            rule_id_for("GET", "/a/{b}"),
            rule_id_for("GET", "/a/{b}")
        );
    }

    fn base_policy() -> String {
        starter_policy("demo-proxy", "t-agent")
    }

    #[test]
    fn the_starter_policy_is_valid_and_denies_by_default() {
        let p = api_proxy::policy::Policy::from_yaml(&base_policy()).unwrap();
        assert_eq!(p.spec.rules.len(), 1);
        assert!(lint(&base_policy()).unwrap().is_empty());
    }

    #[test]
    fn approved_candidates_become_valid_policy() {
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/repos/{owner}/{repo}/issues".into(),
            path_params: BTreeMap::from([(
                "owner".to_string(),
                ParamConstraint { equals: Some("acme".into()), in_: None },
            )]),
            subjects: vec!["agent".into()],
        }];

        let out = apply_candidates(&base_policy(), &approved, 2, Mode::DryRun).unwrap();
        let policy = api_proxy::policy::Policy::from_yaml(&out).unwrap();

        assert_eq!(policy.metadata.version, 2);
        assert_eq!(policy.metadata.mode, api_proxy::policy::Mode::DryRun);
        assert_eq!(policy.spec.rules.len(), 2, "starter deny rule plus the new allow rule");
    }

    /// The test that proves the loop closes: a rule generated from an approved candidate
    /// actually permits the traffic it was derived from, and still denies neighbours.
    #[test]
    fn a_generated_rule_permits_the_traffic_it_came_from() {
        use api_proxy::canon::canonicalise;
        use api_proxy::policy::{ClientIdentity, Outcome, Policy};

        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/repos/{owner}/{repo}/issues".into(),
            path_params: BTreeMap::from([(
                "owner".to_string(),
                ParamConstraint { equals: Some("acme".into()), in_: None },
            )]),
            subjects: vec!["agent".into()],
        }];
        let yaml = apply_candidates(&base_policy(), &approved, 2, Mode::Enforce).unwrap();
        let policy = Policy::from_yaml(&yaml).unwrap();
        let id = ClientIdentity::TokenId("t-agent".into());

        let permitted =
            canonicalise("GET", "/repos/acme/service-a/issues", None, &[], vec![]).unwrap();
        assert_eq!(policy.decide(&permitted, &id).outcome, Outcome::Allow);

        // The constraint the reviewer pinned still bites.
        let other_owner =
            canonicalise("GET", "/repos/evil/service-a/issues", None, &[], vec![]).unwrap();
        assert_eq!(policy.decide(&other_owner, &id).outcome, Outcome::Deny);

        // And the starter deny rule is untouched.
        let secrets = canonicalise(
            "GET",
            "/repos/acme/service-a/actions/secrets/KEY",
            None,
            &[],
            vec![],
        )
        .unwrap();
        assert_eq!(policy.decide(&secrets, &id).outcome, Outcome::Deny);
    }

    #[test]
    fn an_unconstrained_candidate_is_accepted_but_linted() {
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/repos/{owner}/{repo}/issues".into(),
            path_params: BTreeMap::new(),
            subjects: vec!["agent".into()],
        }];
        let out = apply_candidates(&base_policy(), &approved, 2, Mode::DryRun).unwrap();
        let warnings = lint(&out).unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("owner")),
            "an unconstrained leading parameter must be flagged: {warnings:?}"
        );
    }

    #[test]
    fn approving_the_same_candidate_twice_is_rejected() {
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/repos/{owner}/{repo}/issues".into(),
            path_params: BTreeMap::new(),
            subjects: vec!["agent".into()],
        }];
        let once = apply_candidates(&base_policy(), &approved, 2, Mode::DryRun).unwrap();
        assert!(matches!(
            apply_candidates(&once, &approved, 3, Mode::DryRun),
            Err(LifecycleError::DuplicateRuleId(_))
        ));
    }

    #[test]
    fn empty_constraints_are_dropped_rather_than_emitted_as_no_op_conditions() {
        // A constraint with no conditions would be rejected by the policy validator, so
        // the assembler must not emit one from an untouched form field.
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/users/{user_id}".into(),
            path_params: BTreeMap::from([("user_id".to_string(), ParamConstraint::default())]),
            subjects: vec!["agent".into()],
        }];
        let out = apply_candidates(&base_policy(), &approved, 2, Mode::DryRun).unwrap();
        assert!(api_proxy::policy::Policy::from_yaml(&out).is_ok());
    }

    #[test]
    fn imported_deny_paths_become_deny_rules_that_win() {
        use api_proxy::canon::canonicalise;
        use api_proxy::policy::{ClientIdentity, Outcome, Policy};

        // Allow the whole repo tree, then deny the secrets subtree beneath it.
        let allowed = apply_candidates(
            &base_policy(),
            &[ApprovedCandidate {
                method: "GET".into(),
                template: "/repos/{owner}/{repo}/actions/secrets/{name}".into(),
                path_params: BTreeMap::new(),
                subjects: vec!["agent".into()],
            }],
            2,
            Mode::Enforce,
        )
        .unwrap();

        let denied = apply_deny_paths(
            &allowed,
            &["/repos/{owner}/{repo}/actions/secrets/{name}".to_string()],
            3,
            Mode::Enforce,
        )
        .unwrap();

        let policy = Policy::from_yaml(&denied).unwrap();
        let id = ClientIdentity::TokenId("t-agent".into());
        let req = canonicalise("GET", "/repos/a/b/actions/secrets/K", None, &[], vec![]).unwrap();

        // Deny takes precedence even though an allow rule matches the same path.
        assert_eq!(policy.decide(&req, &id).outcome, Outcome::Deny);
    }

    #[test]
    fn reimporting_the_same_deny_paths_is_idempotent() {
        let once =
            apply_deny_paths(&base_policy(), &["/a/{b}/secrets".to_string()], 2, Mode::Learn)
                .unwrap();
        let twice =
            apply_deny_paths(&once, &["/a/{b}/secrets".to_string()], 3, Mode::Learn).unwrap();
        let p = api_proxy::policy::Policy::from_yaml(&twice).unwrap();
        // Starter deny rule plus one imported deny rule, not two.
        assert_eq!(p.spec.rules.len(), 2);
    }

    #[test]
    fn retarget_changes_version_and_mode_only() {
        let out = retarget(&base_policy(), 9, Mode::Enforce).unwrap();
        let p = api_proxy::policy::Policy::from_yaml(&out).unwrap();
        assert_eq!(p.metadata.version, 9);
        assert_eq!(p.metadata.mode, api_proxy::policy::Mode::Enforce);
        assert_eq!(p.spec.rules.len(), 1);
    }

    #[test]
    fn a_candidate_producing_an_invalid_template_is_rejected_at_assembly() {
        // `{owner}s` mixes literal and parameter in one segment; the data plane's parser
        // rejects it, so assembly must fail here rather than at proxy startup.
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/repos/{owner}s/issues".into(),
            path_params: BTreeMap::new(),
            subjects: vec!["agent".into()],
        }];
        assert!(matches!(
            apply_candidates(&base_policy(), &approved, 2, Mode::DryRun),
            Err(LifecycleError::AssemblyProducedInvalidPolicy(_))
        ));
    }

    #[test]
    fn a_candidate_naming_an_unknown_subject_is_rejected_at_assembly() {
        let approved = vec![ApprovedCandidate {
            method: "GET".into(),
            template: "/x".into(),
            path_params: BTreeMap::new(),
            subjects: vec!["ghost".into()],
        }];
        assert!(matches!(
            apply_candidates(&base_policy(), &approved, 2, Mode::DryRun),
            Err(LifecycleError::AssemblyProducedInvalidPolicy(_))
        ));
    }
}

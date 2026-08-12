//! Learning mode (architecture doc section 8.4).
//!
//! Raw path logging produces unusable policy — a million distinct `/users/{id}` paths
//! rather than one rule. This module clusters observed paths into templates by
//! identifying which segments are variable.
//!
//! # What this does not do
//!
//! It records behaviour, not correctness. If the workload was compromised or
//! misconfigured during the learning window, the attack is learned as normal and will be
//! proposed as policy. Candidates are proposals for human approval, never a discovered
//! ground truth, and the API reflects that: nothing here promotes anything.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone)]
pub struct Observation {
    pub method: String,
    pub segments: Vec<String>,
    pub subject: String,
    pub session: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone)]
pub struct LearnConfig {
    /// Distinct values at one position before it is treated as variable, when the values
    /// are not obviously identifier-shaped.
    pub min_distinct_for_param: usize,
    /// Fraction of observations that must be distinct at a position for it to count as
    /// variable on cardinality grounds alone.
    pub distinct_ratio: f64,
}

impl Default for LearnConfig {
    fn default() -> Self {
        Self { min_distinct_for_param: 5, distinct_ratio: 0.5 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub observations: usize,
    pub distinct_sessions: usize,
    pub distinct_subjects: usize,
    pub first_seen: String,
    pub last_seen: String,
    /// Distinct values seen for each captured parameter, capped for display.
    pub sample_values: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateRule {
    pub method: String,
    pub template: String,
    pub evidence: Evidence,
    /// Warnings a reviewer should read before approving.
    pub cautions: Vec<String>,
}

/// Does this segment look like an identifier rather than a fixed path element?
fn looks_like_identifier(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    // Numeric ids.
    if s.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // UUID.
    if s.len() == 36
        && s.chars()
            .enumerate()
            .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' } else { c.is_ascii_hexdigit() })
    {
        return true;
    }
    // Long hex — commit shas, digests.
    if s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    // Opaque token-ish: long, mixed alphabet.
    if s.len() >= 20 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        let has_digit = s.chars().any(|c| c.is_ascii_digit());
        let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
        if has_digit && has_alpha {
            return true;
        }
    }
    false
}

/// Suggest a parameter name from the preceding literal segment. Heuristic only — the
/// reviewer is expected to rename it.
fn suggest_name(prev_literal: Option<&str>, index: usize, taken: &BTreeSet<String>) -> String {
    let base = match prev_literal {
        Some(p) if !p.is_empty() => {
            let singular = p.strip_suffix('s').unwrap_or(p);
            format!("{}_id", singular.replace('-', "_"))
        }
        _ => format!("param{index}"),
    };
    if !taken.contains(&base) {
        return base;
    }
    let mut n = 2;
    loop {
        let candidate = format!("{base}{n}");
        if !taken.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Literal(String),
    Param(String),
}

impl Seg {
    fn render(&self) -> String {
        match self {
            Seg::Literal(s) => s.clone(),
            Seg::Param(n) => format!("{{{n}}}"),
        }
    }
}

#[derive(Default)]
pub struct Learner {
    observations: Vec<Observation>,
    config: LearnConfig,
}

impl Learner {
    pub fn new(config: LearnConfig) -> Self {
        Self { observations: Vec::new(), config }
    }

    pub fn observe(&mut self, o: Observation) {
        self.observations.push(o);
    }

    pub fn len(&self) -> usize {
        self.observations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }

    /// Cluster observations into candidate rules, one set per HTTP method.
    pub fn candidates(&self) -> Vec<CandidateRule> {
        let mut by_method: HashMap<&str, Vec<&Observation>> = HashMap::new();
        for o in &self.observations {
            by_method.entry(&o.method).or_default().push(o);
        }

        let mut out = Vec::new();
        for (method, obs) in by_method {
            let paths: Vec<&[String]> = obs.iter().map(|o| o.segments.as_slice()).collect();
            let mut taken = BTreeSet::new();
            let templates = self.cluster(&paths, None, 0, &mut taken);

            for tmpl in templates {
                let rendered = format!(
                    "/{}",
                    tmpl.iter().map(|s| s.render()).collect::<Vec<_>>().join("/")
                );
                let matching: Vec<&&Observation> =
                    obs.iter().filter(|o| template_matches(&tmpl, &o.segments)).collect();
                if matching.is_empty() {
                    continue;
                }

                let mut sessions = BTreeSet::new();
                let mut subjects = BTreeSet::new();
                let mut timestamps = Vec::new();
                let mut samples: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

                for o in &matching {
                    if let Some(s) = &o.session {
                        sessions.insert(s.clone());
                    }
                    subjects.insert(o.subject.clone());
                    timestamps.push(o.timestamp.clone());
                    for (i, seg) in tmpl.iter().enumerate() {
                        if let Seg::Param(name) = seg {
                            if let Some(v) = o.segments.get(i) {
                                samples.entry(name.clone()).or_default().insert(v.clone());
                            }
                        }
                    }
                }
                timestamps.sort();

                let sample_values = samples
                    .into_iter()
                    .map(|(k, v)| (k, v.into_iter().take(5).collect::<Vec<_>>()))
                    .collect();

                let mut cautions = Vec::new();
                if matching.len() < 5 {
                    cautions.push(format!(
                        "only {} observation(s); too few to conclude this path is routine",
                        matching.len()
                    ));
                }
                // Absent session data is not evidence of narrow usage, so say nothing
                // rather than cautioning on every candidate.
                if sessions.len() == 1 {
                    cautions.push(
                        "observed in a single session; may be incidental rather than routine"
                            .to_string(),
                    );
                }
                if tmpl.iter().take(2).any(|s| matches!(s, Seg::Param(_))) {
                    cautions.push(
                        "a parameter appears early in the path; without a constraint this rule \
                         will permit far more than was observed"
                            .to_string(),
                    );
                }

                out.push(CandidateRule {
                    method: method.to_string(),
                    template: rendered,
                    evidence: Evidence {
                        observations: matching.len(),
                        distinct_sessions: sessions.len(),
                        distinct_subjects: subjects.len(),
                        first_seen: timestamps.first().cloned().unwrap_or_default(),
                        last_seen: timestamps.last().cloned().unwrap_or_default(),
                        sample_values,
                    },
                    cautions,
                });
            }
        }

        out.sort_by(|a, b| (a.method.clone(), a.template.clone()).cmp(&(b.method.clone(), b.template.clone())));
        out
    }

    /// Recursive trie walk. At each position, decide whether the observed values are a
    /// fixed set of literals or instances of one variable.
    fn cluster(
        &self,
        paths: &[&[String]],
        prev_literal: Option<&str>,
        depth: usize,
        taken: &mut BTreeSet<String>,
    ) -> Vec<Vec<Seg>> {
        let mut result = Vec::new();

        let terminal = paths.iter().any(|p| p.is_empty());
        if terminal {
            result.push(Vec::new());
        }

        let live: Vec<&&[String]> = paths.iter().filter(|p| !p.is_empty()).collect();
        if live.is_empty() {
            return result;
        }

        let heads: Vec<&String> = live.iter().map(|p| &p[0]).collect();
        let distinct: BTreeSet<&String> = heads.iter().copied().collect();

        let all_identifier = distinct.iter().all(|s| looks_like_identifier(s));
        let high_cardinality = distinct.len() >= self.config.min_distinct_for_param
            && (distinct.len() as f64 / heads.len() as f64) >= self.config.distinct_ratio;
        let is_param = all_identifier || high_cardinality;

        if is_param {
            let name = suggest_name(prev_literal, depth, taken);
            taken.insert(name.clone());
            let tails: Vec<&[String]> = live.iter().map(|p| &p[1..]).collect();
            for mut sub in self.cluster(&tails, None, depth + 1, taken) {
                let mut segs = vec![Seg::Param(name.clone())];
                segs.append(&mut sub);
                result.push(segs);
            }
        } else {
            for key in distinct {
                let group: Vec<&[String]> = live
                    .iter()
                    .filter(|p| &p[0] == key)
                    .map(|p| &p[1..])
                    .collect();
                for mut sub in self.cluster(&group, Some(key), depth + 1, taken) {
                    let mut segs = vec![Seg::Literal(key.clone())];
                    segs.append(&mut sub);
                    result.push(segs);
                }
            }
        }

        result
    }
}

fn template_matches(tmpl: &[Seg], path: &[String]) -> bool {
    if tmpl.len() != path.len() {
        return false;
    }
    tmpl.iter().zip(path).all(|(t, p)| match t {
        Seg::Literal(l) => l == p,
        Seg::Param(_) => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(method: &str, path: &str, session: &str, ts: &str) -> Observation {
        Observation {
            method: method.to_string(),
            segments: path.trim_matches('/').split('/').map(String::from).collect(),
            subject: "ci-agent".to_string(),
            session: Some(session.to_string()),
            timestamp: ts.to_string(),
        }
    }

    #[test]
    fn numeric_ids_collapse_into_one_template() {
        let mut l = Learner::new(LearnConfig::default());
        for (i, id) in [1, 2, 3, 4, 5, 6].iter().enumerate() {
            l.observe(obs("GET", &format!("/users/{id}"), &format!("s{i}"), "2026-08-12T00:00:00Z"));
        }
        let c = l.candidates();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].template, "/users/{user_id}");
        assert_eq!(c[0].evidence.observations, 6);
    }

    #[test]
    fn a_single_numeric_observation_is_still_recognised_as_an_identifier() {
        let mut l = Learner::new(LearnConfig::default());
        l.observe(obs("GET", "/users/12345", "s1", "2026-08-12T00:00:00Z"));
        let c = l.candidates();
        assert_eq!(c[0].template, "/users/{user_id}");
    }

    #[test]
    fn uuids_are_recognised() {
        let mut l = Learner::new(LearnConfig::default());
        l.observe(obs(
            "GET",
            "/items/3f2504e0-4f89-11d3-9a0c-0305e82c3301",
            "s1",
            "2026-08-12T00:00:00Z",
        ));
        assert_eq!(l.candidates()[0].template, "/items/{item_id}");
    }

    #[test]
    fn fixed_vocabulary_segments_stay_literal() {
        let mut l = Learner::new(LearnConfig::default());
        for i in 0..10 {
            l.observe(obs("GET", "/repos/acme/service-a/issues", &format!("s{i}"), "t"));
            l.observe(obs("GET", "/repos/acme/service-a/pulls", &format!("s{i}"), "t"));
        }
        let templates: Vec<String> = l.candidates().iter().map(|c| c.template.clone()).collect();
        assert!(templates.iter().any(|t| t == "/repos/acme/service-a/issues"), "got {templates:?}");
        assert!(templates.iter().any(|t| t == "/repos/acme/service-a/pulls"), "got {templates:?}");
        assert_eq!(templates.len(), 2);
    }

    #[test]
    fn distinct_branches_do_not_merge_into_a_bogus_template() {
        // /users/... and /repos/... must not collapse to /{param0}/...
        let mut l = Learner::new(LearnConfig::default());
        for i in 0..6 {
            l.observe(obs("GET", &format!("/users/{i}"), &format!("s{i}"), "t"));
            l.observe(obs("GET", &format!("/repos/{i}"), &format!("s{i}"), "t"));
        }
        let templates: Vec<String> = l.candidates().iter().map(|c| c.template.clone()).collect();
        assert!(templates.iter().any(|t| t == "/users/{user_id}"), "got {templates:?}");
        assert!(templates.iter().any(|t| t == "/repos/{repo_id}"), "got {templates:?}");
        assert!(!templates.iter().any(|t| t.starts_with("/{")));
    }

    #[test]
    fn methods_are_clustered_separately() {
        let mut l = Learner::new(LearnConfig::default());
        l.observe(obs("GET", "/users/1", "s1", "t"));
        l.observe(obs("POST", "/users/1", "s1", "t"));
        let c = l.candidates();
        assert_eq!(c.len(), 2);
        assert!(c.iter().any(|r| r.method == "GET"));
        assert!(c.iter().any(|r| r.method == "POST"));
    }

    #[test]
    fn nested_paths_that_end_early_are_kept_as_their_own_template() {
        let mut l = Learner::new(LearnConfig::default());
        for i in 0..6 {
            l.observe(obs("GET", &format!("/users/{i}"), &format!("s{i}"), "t"));
            l.observe(obs("GET", &format!("/users/{i}/posts"), &format!("s{i}"), "t"));
        }
        let templates: Vec<String> = l.candidates().iter().map(|c| c.template.clone()).collect();
        assert!(templates.iter().any(|t| t == "/users/{user_id}"), "got {templates:?}");
        assert!(templates.iter().any(|t| t == "/users/{user_id}/posts"), "got {templates:?}");
    }

    #[test]
    fn evidence_records_sessions_subjects_and_samples() {
        let mut l = Learner::new(LearnConfig::default());
        l.observe(obs("GET", "/users/1", "s1", "2026-08-01T00:00:00Z"));
        l.observe(obs("GET", "/users/2", "s2", "2026-08-03T00:00:00Z"));
        l.observe(obs("GET", "/users/3", "s2", "2026-08-02T00:00:00Z"));
        let c = &l.candidates()[0];
        assert_eq!(c.evidence.observations, 3);
        assert_eq!(c.evidence.distinct_sessions, 2);
        assert_eq!(c.evidence.distinct_subjects, 1);
        assert_eq!(c.evidence.first_seen, "2026-08-01T00:00:00Z");
        assert_eq!(c.evidence.last_seen, "2026-08-03T00:00:00Z");
        assert_eq!(c.evidence.sample_values["user_id"].len(), 3);
    }

    #[test]
    fn thin_evidence_produces_cautions_for_the_reviewer() {
        let mut l = Learner::new(LearnConfig::default());
        l.observe(obs("GET", "/users/1", "s1", "t"));
        let c = &l.candidates()[0];
        assert!(c.cautions.iter().any(|w| w.contains("observation")));
        assert!(c.cautions.iter().any(|w| w.contains("single session")));
    }

    #[test]
    fn early_parameters_are_flagged_as_overly_broad() {
        let mut l = Learner::new(LearnConfig::default());
        for i in 0..10 {
            l.observe(obs("GET", &format!("/{i}/detail"), &format!("s{i}"), "t"));
        }
        let c = &l.candidates()[0];
        assert!(c.cautions.iter().any(|w| w.contains("permit far more")));
    }

    #[test]
    fn identifier_detection_does_not_fire_on_ordinary_words() {
        assert!(!looks_like_identifier("issues"));
        assert!(!looks_like_identifier("actions"));
        assert!(!looks_like_identifier("v1"));
        assert!(!looks_like_identifier("service-a"));
        assert!(looks_like_identifier("12345"));
        assert!(looks_like_identifier("a1b2c3d4e5f60718"));
    }

    #[test]
    fn parameter_names_do_not_collide() {
        let mut l = Learner::new(LearnConfig::default());
        for i in 0..6 {
            l.observe(obs("GET", &format!("/repos/{i}/repos/{i}"), &format!("s{i}"), "t"));
        }
        let t = &l.candidates()[0].template;
        // Two params derived from the same preceding literal must still be distinct.
        assert!(t.contains("{repo_id}"), "template was {t}");
        assert!(t.contains("{repo_id2}"), "template was {t}");
    }
}

//! Offline scoring of separately pinned labels and observations.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenSuite {
    corpus: CorpusProvenanceRecord,
    label_reviewer: String,
    approvals: Vec<ComparisonApprovalRecord>,
    cases: Vec<HoldoutCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observations {
    pub tool: String,
    pub binary_sha256: String,
    pub labels_sha256: String,
    pub archive_sha256: String,
    rows: Vec<(String, String, HoldoutOutcome)>,
}

impl FrozenSuite {
    pub fn score(
        &self,
        run: Observations,
        labels_digest: &str,
    ) -> Result<HoldoutScorecard, String> {
        audit_provenance_manifest(
            &DetSet::new(),
            &[],
            std::slice::from_ref(&self.corpus),
            &self.approvals,
        )
        .map_err(|errors| errors.join(", "))?;
        if self.label_reviewer.trim().is_empty()
            || self.cases.is_empty()
            || run.archive_sha256 != self.corpus.archive_sha256
            || run.labels_sha256 != labels_digest
        {
            return Err("unreviewed or mismatched holdout evidence".into());
        }
        let mut approvals = self
            .approvals
            .iter()
            .filter(|a| a.tool == run.tool && a.binary_sha256 == run.binary_sha256);
        let approval = approvals.next().ok_or("unapproved scanner binary")?;
        if approvals.next().is_some()
            || !approval
                .permitted_channels
                .iter()
                .any(|c| c == "internal-ci")
            || approval.corpus_license != self.corpus.license
        {
            return Err("ambiguous approval or incompatible channel or corpus".into());
        }
        let mut rows = DetMap::new();
        let mut duplicates = 0usize;
        for (target, rule, outcome) in run.rows {
            duplicates = duplicates
                .checked_add(outcome.duplicate_count)
                .ok_or("duplicate count overflow")?;
            if (outcome.skipped_or_timed_out && outcome.detected)
                || (!outcome.detected && outcome.duplicate_count != 0)
                || rows.insert((target, rule), outcome).is_some()
            {
                return Err("contradictory or duplicate observation".into());
            }
        }
        let mut scored = Vec::with_capacity(self.cases.len());
        for case in &self.cases {
            if [&case.family, &case.target, &case.rule_id]
                .iter()
                .any(|s| s.trim().is_empty())
            {
                return Err("empty holdout key".into());
            }
            let outcome = rows
                .remove(&(case.target.clone(), case.rule_id.clone()))
                .ok_or("missing observation or duplicate label")?;
            scored.push((case.clone(), outcome));
        }
        if !rows.is_empty() {
            return Err("unexpected observations".into());
        }
        Ok(evaluate_holdout_suite(&scored))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_score_rejects_drift_and_missing_cases() {
        let digest = "a".repeat(64);
        let mut suite:FrozenSuite=serde_json::from_value(serde_json::json!({
            "corpus":{"corpus_id":"synthetic","license":"MIT","source_revision":"fixture","archive_sha256":digest,"clean_room_or_redacted_secrets":true},
            "label_reviewer":"fixture",
            "approvals":[{"tool":"fouine","version":"fixture","binary_sha256":digest,"engine_license":"Apache-2.0","checks_or_rules_license":"Apache-2.0","corpus_license":"MIT","reviewer":"fixture","permitted_channels":["internal-ci"]}],
            "cases":[{"family":"docker","target":"sample","rule_id":"demo","label":"positive","critical":true}]
        })).unwrap();
        let run = || Observations {
            tool: "fouine".into(),
            binary_sha256: digest.clone(),
            labels_sha256: digest.clone(),
            archive_sha256: digest.clone(),
            rows: vec![(
                "sample".into(),
                "demo".into(),
                HoldoutOutcome {
                    detected: false,
                    skipped_or_timed_out: true,
                    duplicate_count: 0,
                },
            )],
        };
        assert_eq!(
            suite.score(run(), &digest).unwrap().overall.critical_misses,
            1
        );
        assert!(suite.score(run(), "wrong").is_err());
        let mut missing = run();
        missing.rows.clear();
        assert!(suite.score(missing, &digest).is_err());
        suite.approvals[0].permitted_channels = vec!["other".into()];
        assert!(suite.score(run(), &digest).is_err());
        suite.approvals[0].tool = "tflint".into();
        assert!(suite.score(run(), &digest).is_err());
    }
}

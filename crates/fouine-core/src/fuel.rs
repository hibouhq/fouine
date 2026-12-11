#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Hardware-independent deterministic logical fuel limits (`ADR-005 §4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FuelLimits {
    pub max_file_bytes: usize,
    pub max_cfg_blocks_per_callable: usize,
    pub max_access_path_depth: usize,
    pub max_scc_fixpoint_iterations: u32,
    pub max_dispatch_targets: usize,
    pub max_hops: u16,
    pub max_helm_tpl_depth: usize,
    pub max_helm_tpl_expansions: usize,
    pub max_helm_rendered_bytes: usize,
}

impl Default for FuelLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 4 * 1024 * 1024,
            max_cfg_blocks_per_callable: 4_096,
            max_access_path_depth: 4,
            max_scc_fixpoint_iterations: 64,
            max_dispatch_targets: 16,
            max_hops: 32,
            max_helm_tpl_depth: 8,
            max_helm_tpl_expansions: 1_024,
            max_helm_rendered_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FuelCounter {
    remaining: u64,
}

impl FuelCounter {
    pub fn new(limit: u64) -> Self {
        Self { remaining: limit }
    }

    pub fn consume(&mut self, units: u64) -> Result<(), SkipReason> {
        match self.remaining.checked_sub(units) {
            Some(next) => {
                self.remaining = next;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(SkipReason::ResourceLimit)
            }
        }
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }
}

/// Structured notification classes matching `ADR-010 §4` and Hibou `ADR-034`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    ParseError,
    ResourceLimit,
    TooLarge,
}

impl SkipReason {
    pub fn sarif_descriptor_id(self) -> &'static str {
        match self {
            Self::ParseError => "fouine.skip.parse_error",
            Self::ResourceLimit => "fouine.skip.resource_limit",
            Self::TooLarge => "fouine.skip.too_large",
        }
    }
}

/// Stable refusal and configuration diagnostic codes (`ADR-007`, `ADR-010`, `ADR-014`, `ADR-016`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum DiagnosticCode {
    RulePythonEval,
    RuleUnsupportedOp,
    RuleInvalidCwe,
    RuleInvalidId,
    RuleDomainMismatch,
    RuleInvalidName,
    RuleDuplicateId,
    RuleDuplicateName,
    RuleRetiredId,
    RuleNamespaceMismatch,
    InvalidSuppression,
    ExternalModuleUnresolved,
    SubchartMissing,
}

impl DiagnosticCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RulePythonEval => "E_RULE_PYTHON_EVAL",
            Self::RuleUnsupportedOp => "E_RULE_UNSUPPORTED_OP",
            Self::RuleInvalidCwe => "E_RULE_INVALID_CWE",
            Self::RuleInvalidId => "E_RULE_INVALID_ID",
            Self::RuleDomainMismatch => "E_RULE_DOMAIN_MISMATCH",
            Self::RuleInvalidName => "E_RULE_INVALID_NAME",
            Self::RuleDuplicateId => "E_RULE_DUPLICATE_ID",
            Self::RuleDuplicateName => "E_RULE_DUPLICATE_NAME",
            Self::RuleRetiredId => "E_RULE_RETIRED_ID",
            Self::RuleNamespaceMismatch => "E_RULE_NAMESPACE_MISMATCH",
            Self::InvalidSuppression => "H-META-001",
            Self::ExternalModuleUnresolved => "fouine.boundary.external_module_unresolved",
            Self::SubchartMissing => "fouine.boundary.subchart_missing",
        }
    }
}

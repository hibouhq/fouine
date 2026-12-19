#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn default_max_workspace_bytes() -> usize {
    512 * 1024 * 1024
}

fn default_max_workspace_files() -> usize {
    100_000
}

fn default_max_ignore_file_bytes() -> usize {
    1024 * 1024
}

fn default_max_graph_nodes() -> usize {
    100_000
}

fn default_max_graph_edges() -> usize {
    250_000
}

fn default_max_graph_join_steps() -> usize {
    1_000_000
}

fn default_max_iac_variants() -> usize {
    64
}

fn default_max_expr_depth() -> usize {
    64
}

fn default_max_expr_steps() -> usize {
    50_000
}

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
    #[serde(default = "default_max_workspace_bytes")]
    pub max_workspace_bytes: usize,
    #[serde(default = "default_max_workspace_files")]
    pub max_workspace_files: usize,
    #[serde(default = "default_max_ignore_file_bytes")]
    pub max_ignore_file_bytes: usize,
    #[serde(default = "default_max_graph_nodes")]
    pub max_graph_nodes: usize,
    #[serde(default = "default_max_graph_edges")]
    pub max_graph_edges: usize,
    #[serde(default = "default_max_graph_join_steps")]
    pub max_graph_join_steps: usize,
    #[serde(default = "default_max_iac_variants")]
    pub max_iac_variants: usize,
    #[serde(default = "default_max_expr_depth")]
    pub max_expr_depth: usize,
    #[serde(default = "default_max_expr_steps")]
    pub max_expr_steps: usize,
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
            max_workspace_bytes: default_max_workspace_bytes(),
            max_workspace_files: default_max_workspace_files(),
            max_ignore_file_bytes: default_max_ignore_file_bytes(),
            max_graph_nodes: default_max_graph_nodes(),
            max_graph_edges: default_max_graph_edges(),
            max_graph_join_steps: default_max_graph_join_steps(),
            max_iac_variants: default_max_iac_variants(),
            max_expr_depth: default_max_expr_depth(),
            max_expr_steps: default_max_expr_steps(),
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
    Timeout,
    TooLarge,
}

impl SkipReason {
    pub fn sarif_descriptor_id(self) -> &'static str {
        match self {
            Self::ParseError => "fouine.skip.parse_error",
            Self::ResourceLimit => "fouine.skip.resource_limit",
            Self::Timeout => "fouine.skip.timeout",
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
    IncompleteTerraformBlock,
    InvalidKubernetesYaml,
    UnresolvedPodSelector,
    IncompletePolicyScope,
    SubchartMissing,
    ResourceBudgetExceeded,
    GraphJoinLimit,
    IacVariantLimit,
    TerraformModuleCycle,
    InvalidKustomization,
    IgnoreFileLimit,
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
            Self::IncompleteTerraformBlock => "fouine.boundary.incomplete_terraform_block",
            Self::InvalidKubernetesYaml => "fouine.boundary.invalid_kubernetes_yaml",
            Self::IncompletePolicyScope => "fouine.boundary.incomplete_policy_scope",
            Self::UnresolvedPodSelector => "fouine.boundary.unresolved_pod_selector",
            Self::SubchartMissing => "fouine.boundary.subchart_missing",
            Self::ResourceBudgetExceeded => "fouine.boundary.resource_budget_exceeded",
            Self::GraphJoinLimit => "fouine.boundary.graph_join_limit",
            Self::IacVariantLimit => "fouine.boundary.iac_variant_limit",
            Self::TerraformModuleCycle => "fouine.boundary.terraform_module_cycle",
            Self::InvalidKustomization => "fouine.boundary.invalid_kustomization",
            Self::IgnoreFileLimit => "fouine.boundary.ignore_file_limit",
        }
    }
}

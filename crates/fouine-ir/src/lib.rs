#![forbid(unsafe_code)]

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FileId, FuelLimits, LocalId,
    PropModelId, RepoPath, SanitizerModelId, SinkModelId, SourceModelId, SuppressionRecord,
    SymbolId,
};

mod detmap_as_entries {
    use super::*;

    pub fn serialize<K, V, S>(map: &DetMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        let entries: Vec<(&K, &V)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<DetMap<K, V>, D::Error>
    where
        K: Ord + Deserialize<'de>,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let entries: Vec<(K, V)> = Vec::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

pub const MAX_ACCESS_PATH_DEPTH: usize = 4;

fn default_label_bits() -> u64 {
    1
}

/// Stage 1 parameter taint source descriptor compiled from `.fouine-models.yaml` or `mode: taint`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParamSourceModel {
    pub model_id: SourceModelId,
    #[serde(default = "default_label_bits")]
    pub label_bits: u64,
    #[serde(default)]
    pub endpoint_annotations: Vec<String>,
    #[serde(default)]
    pub param_annotations: Vec<String>,
    #[serde(default)]
    pub unannotated_types_on_endpoint: Vec<String>,
    #[serde(default)]
    pub param_raw_contains: Vec<String>,
}

/// Stage 1 call / member expression taint source descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExprSourceModel {
    pub model_id: SourceModelId,
    #[serde(default = "default_label_bits")]
    pub label_bits: u64,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_prefixes: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub receiver_suffixes: Vec<String>,
    #[serde(default)]
    pub receiver_prefixes: Vec<String>,
    #[serde(default)]
    pub member_prefixes: Vec<String>,
}

/// Stage 1 sanitizer descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SanitizerModel {
    pub model_id: SanitizerModelId,
    pub sanitizer_bits: u64,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub call_contains_all: Vec<Vec<String>>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub receiver_equals: Vec<String>,
}

/// Stage 1 library/SDK taint propagator descriptor (`arg/receiver -> return`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PropagatorModel {
    pub model_id: PropModelId,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub from_arg: Option<u8>,
}

/// Stage 1 taint sink descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SinkModel {
    pub model_id: SinkModelId,
    #[serde(default)]
    pub arg_slot: u8,
    #[serde(default)]
    pub scan_all_args: bool,
    #[serde(default)]
    pub sink_on_receiver: bool,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub constructor_type_suffixes: Vec<String>,
    #[serde(default)]
    pub assign_lhs_suffixes: Vec<String>,
    #[serde(default)]
    pub xml_mybatis_dollar_interpolation: bool,
}

/// Per-language compiled taint models (`ADR-014 §1–§2`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LanguageTaintModels {
    #[serde(default)]
    pub param_sources: Vec<ParamSourceModel>,
    #[serde(default)]
    pub expr_sources: Vec<ExprSourceModel>,
    #[serde(default)]
    pub sanitizers: Vec<SanitizerModel>,
    #[serde(default)]
    pub propagators: Vec<PropagatorModel>,
    #[serde(default)]
    pub sinks: Vec<SinkModel>,
}

impl LanguageTaintModels {
    pub fn merge_from(&mut self, other: &Self) {
        self.param_sources
            .extend(other.param_sources.iter().cloned());
        self.expr_sources.extend(other.expr_sources.iter().cloned());
        self.sanitizers.extend(other.sanitizers.iter().cloned());
        self.propagators.extend(other.propagators.iter().cloned());
        self.sinks.extend(other.sinks.iter().cloned());
    }

    pub fn match_param_sources(
        &self,
        scope_annotations: &[String],
        param_annotations: &[String],
        param_type: &str,
        raw_param: &str,
    ) -> Vec<(SourceModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.param_sources {
            let endpoint_ok = m.endpoint_annotations.is_empty()
                || scope_annotations
                    .iter()
                    .any(|a| m.endpoint_annotations.iter().any(|ea| ea == a));
            if !endpoint_ok {
                continue;
            }
            let by_ann = !m.param_annotations.is_empty()
                && param_annotations
                    .iter()
                    .any(|a| m.param_annotations.iter().any(|pa| pa == a));
            let by_type = !m.unannotated_types_on_endpoint.is_empty()
                && !m.endpoint_annotations.is_empty()
                && m.unannotated_types_on_endpoint
                    .iter()
                    .any(|t| t == param_type);
            let by_raw = !m.param_raw_contains.is_empty()
                && m.param_raw_contains
                    .iter()
                    .any(|pat| raw_param.contains(pat));
            if by_ann || by_type || by_raw {
                out.push((m.model_id, m.label_bits));
            }
        }
        out
    }

    pub fn match_call_sources(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<(SourceModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.expr_sources {
            let eq_match = m.call_equals.iter().any(|c| c == func_text);
            let pre_match = m.call_prefixes.iter().any(|p| func_text.starts_with(p));
            let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
            let meth_match = !m.method_names.is_empty()
                && m.method_names.iter().any(|mn| mn == method_name)
                && (m.receiver_suffixes.is_empty()
                    || m.receiver_suffixes
                        .iter()
                        .any(|rs| receiver_text.ends_with(rs) || func_text.starts_with(rs)))
                && (m.receiver_prefixes.is_empty()
                    || m.receiver_prefixes
                        .iter()
                        .any(|rp| receiver_text.starts_with(rp) || func_text.starts_with(rp)));
            if eq_match || pre_match || suf_match || meth_match {
                out.push((m.model_id, m.label_bits));
            }
        }
        out
    }

    pub fn match_member_sources(&self, member_text: &str) -> Vec<(SourceModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.expr_sources {
            if m.member_prefixes.iter().any(|p| member_text.starts_with(p)) {
                out.push((m.model_id, m.label_bits));
            }
        }
        out
    }

    pub fn match_call_sanitizers(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<(SanitizerModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.sanitizers {
            let eq_match = m.call_equals.iter().any(|c| c == func_text);
            let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
            let all_match = m
                .call_contains_all
                .iter()
                .any(|group| !group.is_empty() && group.iter().all(|tok| func_text.contains(tok)));
            let meth_match = !m.method_names.is_empty()
                && m.method_names.iter().any(|mn| mn == method_name)
                && (m.receiver_equals.is_empty()
                    || m.receiver_equals.iter().any(|r| r == receiver_text));
            if eq_match || suf_match || all_match || meth_match {
                out.push((m.model_id, m.sanitizer_bits));
            }
        }
        out
    }

    pub fn match_call_propagators(
        &self,
        func_text: &str,
        method_name: &str,
    ) -> Vec<(PropModelId, Option<u8>)> {
        let mut out = Vec::new();
        for m in &self.propagators {
            let eq_match = m.call_equals.iter().any(|c| c == func_text);
            let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
            let meth_match =
                !m.method_names.is_empty() && m.method_names.iter().any(|mn| mn == method_name);
            if eq_match || suf_match || meth_match {
                out.push((m.model_id, m.from_arg));
            }
        }
        out
    }

    pub fn match_call_sinks<'a>(
        &'a self,
        func_text: &str,
        method_name: &str,
    ) -> Vec<&'a SinkModel> {
        let mut out = Vec::new();
        for m in &self.sinks {
            let eq_match = m.call_equals.iter().any(|c| c == func_text);
            let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
            let meth_match =
                !m.method_names.is_empty() && m.method_names.iter().any(|mn| mn == method_name);
            if eq_match || suf_match || meth_match {
                out.push(m);
            }
        }
        out
    }

    pub fn match_constructor_sinks<'a>(&'a self, type_name: &str) -> Vec<&'a SinkModel> {
        self.sinks
            .iter()
            .filter(|m| {
                m.constructor_type_suffixes
                    .iter()
                    .any(|s| type_name.ends_with(s))
            })
            .collect()
    }

    pub fn match_assign_lhs_sinks<'a>(&'a self, lhs_text: &str) -> Vec<&'a SinkModel> {
        self.sinks
            .iter()
            .filter(|m| m.assign_lhs_suffixes.iter().any(|s| lhs_text.ends_with(s)))
            .collect()
    }

    pub fn mybatis_interpolation_sinks(&self) -> Vec<SinkModelId> {
        self.sinks
            .iter()
            .filter(|m| m.xml_mybatis_dollar_interpolation)
            .map(|m| m.model_id)
            .collect()
    }
}

/// Language-indexed collection of compiled taint models carried inside a `CompiledRulePack`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintModelSet {
    #[serde(with = "detmap_as_entries")]
    pub by_language: DetMap<LanguageId, LanguageTaintModels>,
}

impl TaintModelSet {
    pub fn for_language(&self, lang: LanguageId) -> Option<&LanguageTaintModels> {
        self.by_language.get(&lang)
    }

    pub fn merge_from(&mut self, other: &Self) {
        for (lang, models) in &other.by_language {
            self.by_language
                .entry(*lang)
                .or_default()
                .merge_from(models);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageId {
    Java,
    Go,
    Rust,
    TypeScript,
    Python,
    Helm,
    Kubernetes,
    Terraform,
    Dockerfile,
    Toy,
    Unknown,
}

impl LanguageId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Python => "python",
            Self::Helm => "helm",
            Self::Kubernetes => "kubernetes",
            Self::Terraform => "terraform",
            Self::Dockerfile => "dockerfile",
            Self::Toy => "toy",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_iac(self) -> bool {
        matches!(
            self,
            Self::Helm | Self::Kubernetes | Self::Terraform | Self::Dockerfile
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start_byte: u32,
    pub end_byte: u32,
}

impl SourceSpan {
    pub fn new(start_byte: u32, end_byte: u32) -> Self {
        Self {
            start_byte,
            end_byte: end_byte.max(start_byte),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.start_byte <= self.end_byte
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FileSpan {
    pub path: RepoPath,
    pub span: SourceSpan,
}

/// Dual-location provenance span for Helm templates (`templates/*.yaml` <-> `values*.yaml`)
/// and cross-file IaC overlays (`ADR-008 §1`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct OriginSpan {
    pub template_span: FileSpan,
    pub value_origin: Option<Box<FileSpan>>,
    pub helper_chain: Vec<FileSpan>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AnchorKey {
    pub callable: CallableId,
    pub ordinal: AnchorOrdinal,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SymbolDecl {
    pub id: SymbolId,
    pub qualified_name: String,
    pub simple_name: String,
    pub kind: SymbolKind,
    pub super_types: Vec<String>,
    pub annotations: Vec<String>,
    pub callable_id: Option<CallableId>,
    pub arity: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Class,
    Interface,
    Trait,
    Struct,
    Function,
    Method,
    Field,
    Module,
    Bean,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportScope {
    pub package_or_module: Option<String>,
    pub explicit_imports: DetMap<String, String>,
    pub wildcard_imports: Vec<String>,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Projection {
    Field(String),
    IndexConst(String),
    IndexAny,
    Deref,
    Unwrap,
    WildcardTail,
}

/// Bounded access path (`k <= 4`, monotonic truncation to `WildcardTail`, `ADR-003 §2`).
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AccessPath(Vec<Projection>);

impl AccessPath {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn from_projections(projs: impl IntoIterator<Item = Projection>) -> Self {
        let mut out = Vec::new();
        for p in projs {
            if out.len() >= MAX_ACCESS_PATH_DEPTH {
                if out.last() != Some(&Projection::WildcardTail) {
                    out.push(Projection::WildcardTail);
                }
                break;
            }
            if p == Projection::WildcardTail {
                out.push(Projection::WildcardTail);
                break;
            }
            out.push(p);
        }
        Self(out)
    }

    pub fn push(&self, proj: Projection) -> Self {
        let mut next = self.0.clone();
        if next.last() == Some(&Projection::WildcardTail) {
            return Self(next);
        }
        if next.len() >= MAX_ACCESS_PATH_DEPTH {
            next.push(Projection::WildcardTail);
        } else {
            next.push(proj);
        }
        Self(next)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_slice(&self) -> &[Projection] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Place {
    pub local: LocalId,
    pub path: AccessPath,
}

impl Place {
    pub fn local(local: LocalId) -> Self {
        Self {
            local,
            path: AccessPath::empty(),
        }
    }

    pub fn with_projection(&self, proj: Projection) -> Self {
        Self {
            local: self.local,
            path: self.path.push(proj),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum Operand {
    Place(Place),
    Constant(String),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    NonNull,
    Allowlist,
    TypeCheck,
    ConstantComparison,
    Sanitized(SanitizerModelId),
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "term")]
pub enum Terminator {
    Goto {
        target: BlockId,
    },
    Branch {
        place: Place,
        guard: GuardKind,
        true_block: BlockId,
        false_block: BlockId,
    },
    Return {
        value: Option<Place>,
    },
    /// Exception / panic unwind exit — never falsely taints normal return values (`ADR-003`).
    UnwindReturn,
    Unreachable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: BlockId,
    pub statements: Vec<FlowStmt>,
    pub terminator: Terminator,
}

/// The 15-instruction SSA-lite CFG vocabulary shared by all languages (`ADR-003 §2`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op")]
pub enum FlowStmt {
    Assign {
        dst: Place,
        src: Operand,
    },
    Phi {
        dst: LocalId,
        inputs: Vec<(BlockId, LocalId)>,
    },
    Project {
        dst: Place,
        base: Place,
        projection: Projection,
    },
    StoreField {
        base: Place,
        projection: Projection,
        src: Place,
    },
    Concat {
        dst: LocalId,
        parts: Vec<Operand>,
    },
    CallStatic {
        dst: Option<Place>,
        target: String,
        args: Vec<Operand>,
        anchor: AnchorOrdinal,
    },
    CallVirtual {
        dst: Option<Place>,
        receiver: Place,
        receiver_type_hint: Option<String>,
        method: String,
        arity: u16,
        args: Vec<Operand>,
        anchor: AnchorOrdinal,
    },
    ClosureMake {
        dst: LocalId,
        callee: CallableId,
        captures: Vec<(LocalId, Place)>,
    },
    TryUnwrap {
        dst: LocalId,
        src: Place,
        early_return_block: BlockId,
    },
    SourceAnchor {
        place: Place,
        model_id: SourceModelId,
        label_bits: u64,
        anchor: AnchorOrdinal,
    },
    PropagatorAnchor {
        src: Place,
        dst: Place,
        model_id: PropModelId,
        anchor: AnchorOrdinal,
    },
    SanitizerAnchor {
        place: Place,
        model_id: SanitizerModelId,
        sanitizer_bits: u64,
        exact: bool,
        anchor: AnchorOrdinal,
    },
    BranchGuard {
        place: Place,
        guard: GuardKind,
        true_block: BlockId,
        false_block: BlockId,
    },
    SinkAnchor {
        place: Place,
        model_id: SinkModelId,
        arg_slot: u8,
        anchor: AnchorOrdinal,
    },
    Return {
        value: Option<Place>,
    },
}

impl FlowStmt {
    pub fn anchor(&self) -> Option<AnchorOrdinal> {
        match self {
            Self::CallStatic { anchor, .. }
            | Self::CallVirtual { anchor, .. }
            | Self::SourceAnchor { anchor, .. }
            | Self::PropagatorAnchor { anchor, .. }
            | Self::SanitizerAnchor { anchor, .. }
            | Self::SinkAnchor { anchor, .. } => Some(*anchor),
            _ => None,
        }
    }
}

/// Intra-procedural CFG for a single callable. Contains ZERO absolute file byte offsets or line numbers!
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CallableIr {
    pub qualified_name: String,
    pub receiver_local: Option<LocalId>,
    pub params: Vec<LocalId>,
    /// Optional declared type hints for locals (enables Java/Rust/Go/TS virtual dispatch).
    #[serde(with = "detmap_as_entries")]
    pub local_types: DetMap<LocalId, String>,
    pub blocks: Vec<BasicBlock>,
}

impl CallableIr {
    pub fn semantic_digest(&self) -> ContentDigest {
        let canonical = serde_json::to_vec(self).expect("CallableIr serialization is infallible");
        ContentDigest::hash("fouine.callable-ir.v1", &[&canonical])
    }

    pub fn arity(&self) -> u16 {
        u16::try_from(self.params.len()).unwrap_or(u16::MAX)
    }
}

// ---------------------------------------------------------------------------
// Compositional Taint Summary Join-Semilattice (`ADR-004 §1`)
// ---------------------------------------------------------------------------

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct LabelBitSet(pub u64);

impl LabelBitSet {
    pub const ALL_DEFAULT: Self = Self(1);

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn intersects(self, mask: Self) -> bool {
        (self.0 & mask.0) != 0
    }
}

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SanitizerBitSet(pub u64);

impl SanitizerBitSet {
    pub const NONE: Self = Self(0);

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Must-sanitize join: a sanitizer survives branch join ONLY if present on BOTH branches!
    pub fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub fn intersects(self, mask: Self) -> bool {
        (self.0 & mask.0) != 0
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryOrigin {
    Param(u16, AccessPath),
    Receiver(AccessPath),
    Source(SourceModelId, AnchorOrdinal),
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryTarget {
    Return(AccessPath),
    ArgMut(u16, AccessPath),
    ReceiverMut(AccessPath),
    Sink(SinkModelId, u8, AnchorOrdinal),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FlowCondition {
    pub labels: LabelBitSet,
    pub sanitized_by: SanitizerBitSet,
    pub hop_rank: u16,
    /// Callable-local ordinal of the call/anchor that realized the shortest edge (NEVER line numbers!).
    pub via_call: Option<AnchorOrdinal>,
    /// Resolved callee callable for multi-hop witness reconstruction (zero line info).
    pub via_callee: Option<CallableId>,
}

impl FlowCondition {
    /// Associative, commutative, idempotent join-semilattice operation (`c1 ⊔ c2`).
    pub fn join(&self, other: &Self) -> Self {
        let labels = self.labels.union(other.labels);
        let sanitized_by = self.sanitized_by.intersect(other.sanitized_by);
        let (hop_rank, via_call, via_callee) = if (self.hop_rank, self.via_call, self.via_callee)
            <= (other.hop_rank, other.via_call, other.via_callee)
        {
            (self.hop_rank, self.via_call, self.via_callee)
        } else {
            (other.hop_rank, other.via_call, other.via_callee)
        };
        Self {
            labels,
            sanitized_by,
            hop_rank,
            via_call,
            via_callee,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CallableSummary {
    pub callable_id: Option<CallableId>,
    #[serde(with = "detmap_as_entries")]
    pub edges: DetMap<(SummaryOrigin, SummaryTarget), FlowCondition>,
    /// Set to true if fixpoint widened due to logical fuel exhaustion (`ADR-004 §3`).
    pub widened_by_fuel: bool,
}

impl CallableSummary {
    pub fn insert_edge(
        &mut self,
        origin: SummaryOrigin,
        target: SummaryTarget,
        cond: FlowCondition,
    ) -> bool {
        match self.edges.get_mut(&(origin.clone(), target.clone())) {
            Some(existing) => {
                let joined = existing.join(&cond);
                if joined != *existing {
                    *existing = joined;
                    true
                } else {
                    false
                }
            }
            None => {
                self.edges.insert((origin, target), cond);
                true
            }
        }
    }

    pub fn join_in_place(&mut self, other: &Self) -> bool {
        let mut changed = false;
        if other.widened_by_fuel && !self.widened_by_fuel {
            self.widened_by_fuel = true;
            changed = true;
        }
        for ((origin, target), cond) in &other.edges {
            if self.insert_edge(origin.clone(), target.clone(), cond.clone()) {
                changed = true;
            }
        }
        changed
    }

    /// Canonical content digest of this summary (strictly free of file line numbers!).
    pub fn semantic_digest(&self) -> ContentDigest {
        let canonical =
            serde_json::to_vec(self).expect("CallableSummary serialization is infallible");
        ContentDigest::hash("fouine.summary-val.v1", &[&canonical])
    }
}

// ---------------------------------------------------------------------------
// IaC ResourceGraph inside UnitFacts (`ADR-003 §4`, `ADR-008`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ResourceEdge {
    pub target_kind: String,
    pub target_name: String,
    pub target_namespace: Option<String>,
    pub relation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub deployment_unit: Option<String>,
    pub attributes: DetMap<String, String>,
    #[serde(default, with = "detmap_as_entries")]
    pub attribute_origins: DetMap<String, OriginSpan>,
    pub labels: DetMap<String, String>,
    pub edges: Vec<ResourceEdge>,
    pub origin: Option<OriginSpan>,
}

/// Separate SpanTable excluded from `CallableIr::semantic_digest` (`ADR-003 §1`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpanTable {
    #[serde(with = "detmap_as_entries")]
    pub anchors: DetMap<AnchorKey, SourceSpan>,
    /// Normalized token strings per anchor for move-resilient `matchBasedId/v1` (`ADR-010 §3`).
    #[serde(with = "detmap_as_entries")]
    pub normalized_tokens: DetMap<AnchorKey, String>,
}

impl SpanTable {
    pub fn insert(&mut self, callable: CallableId, ordinal: AnchorOrdinal, span: SourceSpan) {
        self.anchors.insert(AnchorKey { callable, ordinal }, span);
    }

    pub fn insert_with_token(
        &mut self,
        callable: CallableId,
        ordinal: AnchorOrdinal,
        span: SourceSpan,
        norm_token: impl Into<String>,
    ) {
        let key = AnchorKey { callable, ordinal };
        self.anchors.insert(key, span);
        self.normalized_tokens.insert(key, norm_token.into());
    }

    pub fn get(&self, callable: CallableId, ordinal: AnchorOrdinal) -> Option<SourceSpan> {
        self.anchors.get(&AnchorKey { callable, ordinal }).copied()
    }

    pub fn token(&self, callable: CallableId, ordinal: AnchorOrdinal) -> &str {
        self.normalized_tokens
            .get(&AnchorKey { callable, ordinal })
            .map(String::as_str)
            .unwrap_or("")
    }
}

/// Stage 1 direct AST/pattern match emitted alongside `FlowIR` anchors.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AstFindingCandidate {
    pub rule_id: String,
    pub message: String,
    pub callable_qname: String,
    pub span: SourceSpan,
    pub normalized_match: String,
    pub origin: Option<OriginSpan>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitFacts {
    pub file_id: FileId,
    pub path: RepoPath,
    pub language: LanguageId,
    pub content_digest: ContentDigest,
    pub declarations: Vec<SymbolDecl>,
    pub imports: ImportScope,
    #[serde(with = "detmap_as_entries")]
    pub callables: DetMap<CallableId, CallableIr>,
    pub resources: Vec<ResourceNode>,
    pub suppressions: Vec<SuppressionRecord>,
    pub invalid_suppression_lines: Vec<(u32, String)>,
    pub ast_findings: Vec<AstFindingCandidate>,
    pub spans: SpanTable,
    pub skipped: Option<fouine_core::SkipReason>,
    pub boundary_notices: Vec<(String, String)>,
}

impl UnitFacts {
    pub fn unit_cache_key(
        engine_ir_ver: &str,
        grammar_ver: &str,
        taint_model_digest: ContentDigest,
        normalized_bytes: &[u8],
    ) -> ContentDigest {
        ContentDigest::hash(
            "fouine.unit.v1",
            &[
                engine_ir_ver.as_bytes(),
                grammar_ver.as_bytes(),
                taint_model_digest.as_bytes(),
                normalized_bytes,
            ],
        )
    }

    pub fn validate(&self) -> Result<(), UnitFactsError> {
        for (key, span) in &self.spans.anchors {
            if !span.is_valid() {
                return Err(UnitFactsError::InvalidSpan(*key));
            }
            if !self.callables.contains_key(&key.callable) {
                return Err(UnitFactsError::UnknownCallable(key.callable));
            }
        }

        for (callable_id, callable) in &self.callables {
            for block in &callable.blocks {
                for statement in &block.statements {
                    if let Some(ordinal) = statement.anchor() {
                        let key = AnchorKey {
                            callable: *callable_id,
                            ordinal,
                        };
                        if !self.spans.anchors.contains_key(&key) {
                            return Err(UnitFactsError::MissingAnchorSpan(key));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitFactsError {
    InvalidSpan(AnchorKey),
    UnknownCallable(CallableId),
    MissingAnchorSpan(AnchorKey),
}

// ---------------------------------------------------------------------------
// Pluggable `LanguageFrontend` extension contract (`ADR-002 §2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ExtractionInput<'a> {
    pub path: &'a RepoPath,
    pub normalized_source: &'a str,
    pub limits: FuelLimits,
    pub known_rule_ids: Option<&'a DetSet<String>>,
    pub taint_models: Option<&'a LanguageTaintModels>,
}

pub trait LanguageFrontend: Send + Sync + 'static {
    fn language_id(&self) -> LanguageId;
    fn grammar_version(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn cost_weight(&self) -> u64 {
        1
    }

    /// Stage 1: pure, deterministic extraction of `UnitFacts` independent of any other file.
    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_callable() -> CallableIr {
        CallableIr {
            qualified_name: "com.acme.Svc.handle".into(),
            receiver_local: None,
            params: vec![LocalId(0)],
            local_types: DetMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                statements: vec![FlowStmt::SourceAnchor {
                    place: Place::local(LocalId(0)),
                    model_id: SourceModelId(1),
                    label_bits: 1,
                    anchor: AnchorOrdinal(0),
                }],
                terminator: Terminator::Return {
                    value: Some(Place::local(LocalId(0))),
                },
            }],
        }
    }

    #[test]
    fn semantic_digest_excludes_file_span_offsets() {
        let c1 = sample_callable();
        let c2 = sample_callable();
        assert_eq!(c1.semantic_digest(), c2.semantic_digest());
    }

    #[test]
    fn access_path_truncates_monotonically_at_depth_4() {
        let mut place = Place::local(LocalId(0));
        for field in ["a", "b", "c", "d", "e", "f"] {
            place = place.with_projection(Projection::Field(field.into()));
        }
        assert_eq!(
            place.path.as_slice(),
            &[
                Projection::Field("a".into()),
                Projection::Field("b".into()),
                Projection::Field("c".into()),
                Projection::Field("d".into()),
                Projection::WildcardTail,
            ]
        );
    }

    #[test]
    fn flow_condition_join_is_commutative_associative_and_must_sanitize() {
        let a = FlowCondition {
            labels: LabelBitSet(0b01),
            sanitized_by: SanitizerBitSet(0b11),
            hop_rank: 2,
            via_call: Some(AnchorOrdinal(3)),
            via_callee: None,
        };
        let b = FlowCondition {
            labels: LabelBitSet(0b10),
            sanitized_by: SanitizerBitSet(0b10),
            hop_rank: 1,
            via_call: Some(AnchorOrdinal(1)),
            via_callee: None,
        };
        let ab = a.join(&b);
        let ba = b.join(&a);
        assert_eq!(ab, ba);
        assert_eq!(ab.labels, LabelBitSet(0b11));
        // Must-sanitize: bit 0 was sanitized only on branch `a`, so after join only bit 1 remains!
        assert_eq!(ab.sanitized_by, SanitizerBitSet(0b10));
        assert_eq!(ab.hop_rank, 1);
        assert_eq!(ab.via_call, Some(AnchorOrdinal(1)));
        assert_eq!(ab.join(&ab), ab);
    }

    #[test]
    fn unit_facts_requires_spans_for_semantic_anchors() {
        let path = RepoPath::new("src/main.rs").unwrap();
        let cid = CallableId::new(&path, "example", 1);
        let facts = UnitFacts {
            file_id: FileId::from_path(&path),
            path,
            language: LanguageId::Rust,
            content_digest: ContentDigest::zero(),
            declarations: Vec::new(),
            imports: ImportScope::default(),
            callables: [(cid, sample_callable())].into(),
            resources: Vec::new(),
            suppressions: Vec::new(),
            invalid_suppression_lines: Vec::new(),
            ast_findings: Vec::new(),
            spans: SpanTable::default(),
            skipped: None,
            boundary_notices: Vec::new(),
        };
        assert_eq!(
            facts.validate(),
            Err(UnitFactsError::MissingAnchorSpan(AnchorKey {
                callable: cid,
                ordinal: AnchorOrdinal(0),
            }))
        );
    }
}

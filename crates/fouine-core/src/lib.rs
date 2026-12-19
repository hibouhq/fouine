#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};

pub mod fuel;
pub mod glob;
pub mod suppression;

pub use fuel::{DiagnosticCode, FuelCounter, FuelLimits, SkipReason};
pub use glob::{glob_matches, glob_may_affect_dir, glob_may_match_extensions_in_dir};
pub use suppression::{
    SuppressionKind, SuppressionParseOutcome, SuppressionPolicy, SuppressionRecord,
    contains_suppression_hint, extract_suppressions,
};

pub type DetMap<K, V> = std::collections::BTreeMap<K, V>;
pub type DetSet<T> = std::collections::BTreeSet<T>;

/// Maximum encoded size of a runtime rulepack in all transports.
pub const MAX_RPACK_BYTES: usize = 16 * 1024 * 1024;

/// Compile-time engine version (`FOUINE_VERSION` in tagged CI releases, `"0.0.0-dev"` locally).
pub const ENGINE_VERSION: &str = env!("FOUINE_ENGINE_VERSION");

/// Returns `true` for untagged local development builds (`"0.0.0-dev"`).
pub fn is_dev_engine_version(version: &str) -> bool {
    version.trim() == "0.0.0-dev"
}

macro_rules! u32_id_type {
    ($name:ident) => {
        #[derive(
            Clone,
            Copy,
            Debug,
            Default,
            Eq,
            Hash,
            Ord,
            PartialEq,
            PartialOrd,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub u32);
    };
}

u32_id_type!(AnchorOrdinal);
u32_id_type!(LocalId);
u32_id_type!(BlockId);
u32_id_type!(SourceModelId);
u32_id_type!(SinkModelId);
u32_id_type!(SanitizerModelId);
u32_id_type!(PropModelId);

/// Stable content-addressed identifier for a source/IaC file (`BLAKE3("fouine.file-id.v1", path)`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FileId(pub ContentDigest);

impl FileId {
    pub fn from_path(path: &RepoPath) -> Self {
        Self(ContentDigest::hash(
            "fouine.file-id.v1",
            &[path.as_str().as_bytes()],
        ))
    }
}

/// Stable content-addressed identifier for a callable (`ADR-004 §3.1`):
/// `BLAKE3("fouine.callable-id.v1", repo_path, symbol_qname, arity)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CallableId(pub ContentDigest);

impl CallableId {
    pub fn new(path: &RepoPath, qualified_name: &str, arity: u16) -> Self {
        Self(ContentDigest::hash(
            "fouine.callable-id.v1",
            &[
                path.as_str().as_bytes(),
                qualified_name.as_bytes(),
                &arity.to_be_bytes(),
            ],
        ))
    }

    pub fn to_hex(self) -> String {
        self.0.to_hex()
    }
}

impl fmt::Display for CallableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Stable content-addressed identifier for an exported symbol declaration.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SymbolId(pub ContentDigest);

impl SymbolId {
    pub fn new(path: &RepoPath, qualified_name: &str) -> Self {
        Self(ContentDigest::hash(
            "fouine.symbol-id.v1",
            &[path.as_str().as_bytes(), qualified_name.as_bytes()],
        ))
    }
}

/// Canonical closed domain registry for official `H-<DOMAIN>-<NNN>` rule IDs (`ADR-016 §1.2`).
pub const OFFICIAL_DOMAINS: &[&str] = &[
    "JAVA", "GO", "RUST", "TS", "PY", "CS", "KT", "PHP", "CPP", "RB", "SH", "K8S", "TF", "DOCKER",
    "CFN", "ARM", "ANS", "OAS", "GHA", "GLCI", "SEC", "META",
];

/// Compact Hibou rule identifier (e.g. `H-JAVA-001`, `H-K8S-001`, `H-SEC-001`, `H-META-001`) or external `<owner>/<id>`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub String);

impl RuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Splits a well-formed official `H-<DOMAIN>-<NNN>` ID into `(domain, ordinal)` (`ADR-016 §1.1`).
    ///
    /// Matches `^H-[A-Z][A-Z0-9]{1,7}-(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,3})$`.
    pub fn parse_hibou_official(id: &str) -> Option<(&str, &str)> {
        let rest = id.strip_prefix("H-")?;
        let (domain, ordinal) = rest.split_once('-')?;
        if !(2..=8).contains(&domain.len()) {
            return None;
        }
        let dbytes = domain.as_bytes();
        if !dbytes[0].is_ascii_uppercase()
            || !dbytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return None;
        }
        let obytes = ordinal.as_bytes();
        if !(3..=4).contains(&obytes.len()) || !obytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if obytes.len() == 3 && ordinal == "000" {
            return None;
        }
        if obytes.len() == 4 && obytes[0] == b'0' {
            return None;
        }
        Some((domain, ordinal))
    }

    /// Returns true if this ID matches the official `H-<DOMAIN>-<NNN>` grammar (`ADR-016 §1.1`).
    pub fn is_hibou_official(id: &str) -> bool {
        Self::parse_hibou_official(id).is_some()
    }

    /// Returns the uppercase `<DOMAIN>` segment if `id` is a valid `H-<DOMAIN>-<NNN>` ID.
    pub fn hibou_domain(id: &str) -> Option<&str> {
        Self::parse_hibou_official(id).map(|(domain, _)| domain)
    }

    /// Returns true if a token looks like a malformed attempt at a `H-*` Hibou rule ID (`H-GO-1`, `H-JVA-001`).
    pub fn looks_like_hibou_typo(tok: &str) -> bool {
        tok.starts_with("H-") && tok.as_bytes().get(2).is_some_and(u8::is_ascii_uppercase)
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct RepoPath(String);

impl RepoPath {
    pub fn new(path: impl AsRef<str>) -> Result<Self, RepoPathError> {
        let path = path.as_ref();
        if path.is_empty() || path.contains('\0') {
            return Err(RepoPathError::EmptyOrInvalid);
        }

        let normalized = path.replace('\\', "/");
        if normalized.starts_with('/')
            || normalized
                .as_bytes()
                .get(1)
                .is_some_and(|byte| *byte == b':')
        {
            return Err(RepoPathError::Absolute);
        }

        let mut components = Vec::new();
        for component in normalized.split('/') {
            match component {
                "" | "." => {}
                ".." => return Err(RepoPathError::ParentTraversal),
                _ => components.push(component),
            }
        }

        if components.is_empty() {
            return Err(RepoPathError::EmptyOrInvalid);
        }

        Ok(Self(components.join("/")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn extension(&self) -> Option<&str> {
        let file_name = self.0.rsplit('/').next()?;
        let (_, ext) = file_name.rsplit_once('.')?;
        if ext.is_empty() { None } else { Some(ext) }
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    pub fn parent(&self) -> Option<&str> {
        self.0.rsplit_once('/').map(|(dir, _)| dir)
    }
}

impl<'de> Deserialize<'de> for RepoPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let path = String::deserialize(deserializer)?;
        Self::new(path).map_err(de::Error::custom)
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepoPathError {
    EmptyOrInvalid,
    Absolute,
    ParentTraversal,
}

impl fmt::Display for RepoPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyOrInvalid => "repository path is empty or contains a NUL byte",
            Self::Absolute => "repository path must be relative",
            Self::ParentTraversal => "repository path must not traverse to a parent",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for RepoPathError {}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentDigest([u8; 32]);

pub struct DigestHasher {
    hasher: blake3::Hasher,
}

impl DigestHasher {
    pub fn update_part(&mut self, part: &[u8]) {
        self.hasher.update(&(part.len() as u64).to_be_bytes());
        self.hasher.update(part);
    }

    pub fn finalize(self) -> ContentDigest {
        ContentDigest(*self.hasher.finalize().as_bytes())
    }
}

impl ContentDigest {
    pub fn hasher(domain: &str) -> DigestHasher {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(domain.len() as u64).to_be_bytes());
        hasher.update(domain.as_bytes());
        DigestHasher { hasher }
    }

    pub fn hash(domain: &str, parts: &[&[u8]]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(domain.len() as u64).to_be_bytes());
        hasher.update(domain.as_bytes());
        for part in parts {
            hasher.update(&(part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn zero() -> Self {
        Self([0u8; 32])
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        let hex = hex.strip_prefix("blake3:").unwrap_or(hex);
        if hex.len() != 64 {
            return Err(DigestParseError);
        }

        let mut bytes = [0; 32];
        for (index, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
            let high = decode_hex(pair[0]).ok_or(DigestParseError)?;
            let low = decode_hex(pair[1]).ok_or(DigestParseError)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DigestParseError;

impl fmt::Display for DigestParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected a 64-character hexadecimal digest")
    }
}

impl std::error::Error for DigestParseError {}

fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 1-based inclusive line and column span matching SARIF 2.1.0 `region`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SpanRegion {
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LineIndex {
    line_starts: Vec<usize>,
    source_len: usize,
}

impl LineIndex {
    pub fn new(source: &[u8]) -> Self {
        let mut line_starts = vec![0];
        let mut offset = 0;
        while offset < source.len() {
            match source[offset] {
                b'\r' if source.get(offset + 1) == Some(&b'\n') => {
                    offset += 2;
                    line_starts.push(offset);
                }
                b'\n' => {
                    offset += 1;
                    line_starts.push(offset);
                }
                _ => offset += 1,
            }
        }
        Self {
            line_starts,
            source_len: source.len(),
        }
    }

    pub fn line_count(&self) -> u32 {
        u32::try_from(self.line_starts.len()).unwrap_or(u32::MAX)
    }

    pub fn line_column(&self, byte_offset: usize) -> Option<(u32, u32)> {
        if byte_offset > self.source_len {
            return None;
        }
        let line = self
            .line_starts
            .partition_point(|start| *start <= byte_offset)
            - 1;
        Some((
            u32::try_from(line + 1).ok()?,
            u32::try_from(byte_offset - self.line_starts[line] + 1).ok()?,
        ))
    }

    pub fn region(&self, start_byte: usize, end_byte: usize) -> Option<SpanRegion> {
        let clamped_start = start_byte.min(self.source_len);
        let clamped_end = end_byte.max(clamped_start).min(self.source_len);
        let (start_line, start_column) = self.line_column(clamped_start)?;
        let (end_line, end_column) = self.line_column(clamped_end)?;
        Some(SpanRegion {
            start_line,
            start_column,
            end_line,
            end_column: end_column.max(start_column),
        })
    }

    pub fn line_range(&self, line_1_based: u32) -> Option<(usize, usize)> {
        let idx = usize::try_from(line_1_based.checked_sub(1)?).ok()?;
        let start = *self.line_starts.get(idx)?;
        let end = self
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(self.source_len);
        Some((start, end))
    }
}

pub fn normalize_newlines(source: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(source.len());
    let mut offset = 0;
    while offset < source.len() {
        if source[offset] == b'\r' && source.get(offset + 1) == Some(&b'\n') {
            normalized.push(b'\n');
            offset += 2;
        } else {
            normalized.push(source[offset]);
            offset += 1;
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_paths_are_canonical_and_confined() {
        assert_eq!(
            RepoPath::new(r".\src\..\file.rs").err(),
            Some(RepoPathError::ParentTraversal)
        );
        assert_eq!(
            RepoPath::new(r".\src\main.rs").unwrap().as_str(),
            "src/main.rs"
        );
        assert_eq!(
            RepoPath::new("/etc/passwd").err(),
            Some(RepoPathError::Absolute)
        );
        assert_eq!(
            RepoPath::new("C:\\source.rs").err(),
            Some(RepoPathError::Absolute)
        );
        assert_eq!(
            RepoPath::new("src/App.java").unwrap().extension(),
            Some("java")
        );
    }

    #[test]
    fn deserialization_cannot_bypass_path_validation() {
        assert!(serde_json::from_str::<RepoPath>("\"../secret.rs\"").is_err());
    }

    #[test]
    fn digests_are_domain_and_boundary_separated() {
        let first = ContentDigest::hash("unit", &[b"ab", b"c"]);
        let second = ContentDigest::hash("unit", &[b"a", b"bc"]);
        assert_ne!(first, second);
        assert_ne!(first, ContentDigest::hash("other", &[b"ab", b"c"]));
        assert_eq!(ContentDigest::from_hex(&first.to_hex()).unwrap(), first);
        assert_eq!(
            ContentDigest::from_hex(&format!("blake3:{}", first.to_hex())).unwrap(),
            first
        );
    }

    #[test]
    fn callable_id_is_content_addressed_and_stable() {
        let p = RepoPath::new("src/Dao.java").unwrap();
        let a = CallableId::new(&p, "com.acme.Dao.query", 1);
        let b = CallableId::new(&p, "com.acme.Dao.query", 1);
        let c = CallableId::new(&p, "com.acme.Dao.query", 2);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn line_index_handles_lf_and_crlf_without_losing_source_offsets() {
        let lf = b"one\ntwo\n";
        let crlf = b"one\r\ntwo\r\n";
        let lf_idx = LineIndex::new(lf);
        let crlf_idx = LineIndex::new(crlf);
        assert_eq!(lf_idx.line_column(4), Some((2, 1)));
        assert_eq!(crlf_idx.line_column(5), Some((2, 1)));
        assert_eq!(normalize_newlines(crlf), lf);
        assert_eq!(
            lf_idx.region(4, 7),
            Some(SpanRegion {
                start_line: 2,
                start_column: 1,
                end_line: 2,
                end_column: 4,
            })
        );
    }
}

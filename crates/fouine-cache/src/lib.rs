#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};

use fouine_core::{CallableId, ContentDigest, DetMap, RepoPath};
use fouine_ir::{AstFindingCandidate, CallableSummary, UnitFacts};
use fouine_taint::SummaryCache;

pub mod oci;
pub mod remote;
pub use oci::{
    DiscoveredOciVersion, OciRulepackClient, PulledRpack, RulepackBlobCache,
    parse_ed25519_public_key, sha256_hex, sign_rpack_bytes, verify_rpack_signature,
};
pub use remote::{RemoteCasClient, sign_manifest, verify_manifest};

const MAGIC: &[u8; 4] = b"FPK1";
const FLAG_RAW: u32 = 0;
const FLAG_ZSTD: u32 = 1;
const HEADER_LEN: usize = 20;
const INDEX_ENTRY_LEN: usize = 52;
const FOOTER_LEN: usize = 32;
pub(crate) const MAX_PACK_BYTES: usize = 32 * 1024 * 1024;
const MAX_UNCOMPRESSED_FRAME_BYTES: usize = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 65_536;
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

pub type PackEntries = BTreeMap<ContentDigest, Vec<u8>>;

pub struct Fpack;

impl Fpack {
    /// Encodes entries into a canonical zstd-compressed `.fpack` (`FPK1`, `ADR-006 §1`).
    pub fn encode_zstd(entries: PackEntries) -> Result<Vec<u8>, PackError> {
        Self::encode_with_flags(entries, FLAG_ZSTD)
    }

    /// Encodes entries into a raw (uncompressed) canonical `.fpack` (`flags = 0`).
    pub fn encode(entries: PackEntries) -> Result<Vec<u8>, PackError> {
        Self::encode_with_flags(entries, FLAG_RAW)
    }

    fn encode_with_flags(entries: PackEntries, flags: u32) -> Result<Vec<u8>, PackError> {
        if entries.len() > MAX_ENTRIES {
            return Err(PackError::TooManyEntries);
        }

        let index_len = entries
            .len()
            .checked_mul(INDEX_ENTRY_LEN)
            .ok_or(PackError::PackTooLarge)?;
        let mut frame_offset = HEADER_LEN;
        let mut index = Vec::with_capacity(index_len);
        let mut frames = Vec::new();

        for (digest, raw_bytes) in &entries {
            if object_digest(raw_bytes) != *digest {
                return Err(PackError::DigestMismatch);
            }
            let stored = match flags {
                FLAG_RAW => raw_bytes.clone(),
                FLAG_ZSTD => {
                    zstd::bulk::compress(raw_bytes, 3).map_err(|_| PackError::CompressionFailed)?
                }
                _ => return Err(PackError::UnsupportedFlags),
            };
            let length = u64::try_from(stored.len()).map_err(|_| PackError::PackTooLarge)?;
            let next_frame_offset = frame_offset
                .checked_add(stored.len())
                .ok_or(PackError::PackTooLarge)?;
            if next_frame_offset
                .checked_add(index_len)
                .and_then(|total| total.checked_add(FOOTER_LEN))
                .is_none_or(|total| total > MAX_PACK_BYTES)
            {
                return Err(PackError::PackTooLarge);
            }
            index.extend_from_slice(digest.as_bytes());
            index.extend_from_slice(&0_u32.to_be_bytes());
            index.extend_from_slice(
                &u64::try_from(frame_offset)
                    .map_err(|_| PackError::PackTooLarge)?
                    .to_be_bytes(),
            );
            index.extend_from_slice(&length.to_be_bytes());
            frame_offset = next_frame_offset;
            frames.extend_from_slice(&stored);
        }

        let index_offset = frame_offset;
        let total_len = index_offset
            .checked_add(index.len())
            .and_then(|length| length.checked_add(FOOTER_LEN))
            .ok_or(PackError::PackTooLarge)?;
        if total_len > MAX_PACK_BYTES {
            return Err(PackError::PackTooLarge);
        }

        let mut pack = Vec::with_capacity(total_len);
        pack.extend_from_slice(MAGIC);
        pack.extend_from_slice(&flags.to_be_bytes());
        pack.extend_from_slice(
            &u32::try_from(entries.len())
                .map_err(|_| PackError::TooManyEntries)?
                .to_be_bytes(),
        );
        pack.extend_from_slice(
            &u64::try_from(index_offset)
                .map_err(|_| PackError::PackTooLarge)?
                .to_be_bytes(),
        );
        pack.extend_from_slice(&frames);
        pack.extend_from_slice(&index);
        let footer = blake3::hash(&pack);
        pack.extend_from_slice(footer.as_bytes());
        Ok(pack)
    }

    pub fn decode(pack: &[u8]) -> Result<PackEntries, PackError> {
        if pack.len() < HEADER_LEN + FOOTER_LEN || pack.len() > MAX_PACK_BYTES {
            return Err(PackError::InvalidLength);
        }
        if &pack[..4] != MAGIC {
            return Err(PackError::InvalidMagic);
        }
        let flags = u32::from_be_bytes(pack[4..8].try_into().expect("fixed flags"));
        if flags != FLAG_RAW && flags != FLAG_ZSTD {
            return Err(PackError::UnsupportedFlags);
        }

        let entry_count =
            u32::from_be_bytes(pack[8..12].try_into().expect("fixed entry count")) as usize;
        if entry_count > MAX_ENTRIES {
            return Err(PackError::TooManyEntries);
        }
        let index_len = entry_count
            .checked_mul(INDEX_ENTRY_LEN)
            .ok_or(PackError::InvalidLength)?;
        let index_offset = usize::try_from(u64::from_be_bytes(
            pack[12..20].try_into().expect("fixed index offset"),
        ))
        .map_err(|_| PackError::InvalidLength)?;
        let index_end = index_offset
            .checked_add(index_len)
            .ok_or(PackError::InvalidLength)?;
        let footer_start = pack.len() - FOOTER_LEN;
        if index_offset < HEADER_LEN || index_end != footer_start {
            return Err(PackError::InvalidLength);
        }

        let expected_footer = blake3::hash(&pack[..footer_start]);
        if expected_footer.as_bytes() != &pack[footer_start..] {
            return Err(PackError::InvalidFooter);
        }

        let mut entries = PackEntries::new();
        let mut previous_digest = None;
        let mut expected_offset = HEADER_LEN;
        for entry_index in 0..entry_count {
            let index_start = index_offset + entry_index * INDEX_ENTRY_LEN;
            let digest_bytes: [u8; 32] = pack[index_start..index_start + 32]
                .try_into()
                .expect("fixed index digest");
            let digest = ContentDigest::from_bytes(digest_bytes);
            if previous_digest.is_some_and(|previous| previous >= digest) {
                return Err(PackError::NonCanonicalIndex);
            }
            previous_digest = Some(digest);

            let frame_id = u32::from_be_bytes(
                pack[index_start + 32..index_start + 36]
                    .try_into()
                    .expect("fixed frame id"),
            );
            if frame_id != 0 {
                return Err(PackError::UnsupportedFrame);
            }
            let offset = usize::try_from(u64::from_be_bytes(
                pack[index_start + 36..index_start + 44]
                    .try_into()
                    .expect("fixed index offset"),
            ))
            .map_err(|_| PackError::InvalidLength)?;
            let length = usize::try_from(u64::from_be_bytes(
                pack[index_start + 44..index_start + 52]
                    .try_into()
                    .expect("fixed index length"),
            ))
            .map_err(|_| PackError::InvalidLength)?;
            let end = offset.checked_add(length).ok_or(PackError::InvalidLength)?;

            if offset != expected_offset || end > index_offset {
                return Err(PackError::InvalidLength);
            }
            let slice = &pack[offset..end];
            let bytes = match flags {
                FLAG_RAW => slice.to_vec(),
                FLAG_ZSTD => {
                    let decoder = zstd::stream::read::Decoder::new(slice)
                        .map_err(|_| PackError::CompressionFailed)?;
                    let mut out = Vec::new();
                    decoder
                        .take((MAX_UNCOMPRESSED_FRAME_BYTES + 1) as u64)
                        .read_to_end(&mut out)
                        .map_err(|_| PackError::CompressionFailed)?;
                    if out.len() > MAX_UNCOMPRESSED_FRAME_BYTES {
                        return Err(PackError::PackTooLarge);
                    }
                    out
                }
                _ => return Err(PackError::UnsupportedFlags),
            };
            if object_digest(&bytes) != digest {
                return Err(PackError::DigestMismatch);
            }
            expected_offset = end;
            entries.insert(digest, bytes);
        }

        if expected_offset != index_offset {
            return Err(PackError::InvalidLength);
        }
        Ok(entries)
    }
}

pub fn object_digest(bytes: &[u8]) -> ContentDigest {
    ContentDigest::hash("fouine.cas.object.v1", &[bytes])
}

#[derive(Debug)]
pub enum PackError {
    InvalidLength,
    InvalidMagic,
    InvalidFooter,
    NonCanonicalIndex,
    DigestMismatch,
    UnsupportedFlags,
    UnsupportedFrame,
    CompressionFailed,
    TooManyEntries,
    PackTooLarge,
}

impl fmt::Display for PackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "invalid or out-of-bounds fpack length",
            Self::InvalidMagic => "invalid fpack magic",
            Self::InvalidFooter => "fpack footer checksum does not match",
            Self::NonCanonicalIndex => "fpack index is not strictly sorted",
            Self::DigestMismatch => "fpack entry digest does not match its content",
            Self::UnsupportedFlags => "fpack uses unsupported flags",
            Self::UnsupportedFrame => "fpack uses an unsupported frame id",
            Self::CompressionFailed => "fpack zstd compression/decompression failed",
            Self::TooManyEntries => "fpack exceeds the entry-count limit",
            Self::PackTooLarge => "fpack exceeds the 32 MiB size limit",
        };
        formatter.write_str(message)
    }
}

impl Error for PackError {}

#[derive(Debug)]
pub enum CacheError {
    Io(io::Error),
    Pack(PackError),
    Serde(serde_json::Error),
    PackDigestMismatch,
    ReadOnlyRemote,
    ForbiddenPresignedUrl,
    UnsupportedRemoteScheme(String),
    InvalidRemoteEndpoint(String),
    InvalidManifestSignature,
    Http(String),
}

impl fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "cache I/O failed: {error}"),
            Self::Pack(error) => write!(formatter, "invalid cache pack: {error}"),
            Self::Serde(error) => write!(formatter, "cache serialization failed: {error}"),
            Self::PackDigestMismatch => {
                formatter.write_str("pack digest does not match its content-addressed path")
            }
            Self::ReadOnlyRemote => {
                formatter.write_str("remote cache is configured read-only; writes are forbidden")
            }
            Self::ForbiddenPresignedUrl => formatter.write_str(
                "presigned S3/cloud URLs are explicitly forbidden by ADR-006; use hibou:// or https:// Artifactory/OCI",
            ),
            Self::UnsupportedRemoteScheme(scheme) => {
                write!(formatter, "unsupported remote cache scheme: {scheme}")
            }
            Self::InvalidRemoteEndpoint(reason) => {
                write!(formatter, "invalid remote cache endpoint: {reason}")
            }
            Self::InvalidManifestSignature => {
                formatter.write_str("cache manifest Ed25519 signature verification failed")
            }
            Self::Http(msg) => write!(formatter, "remote CAS HTTP error: {msg}"),
        }
    }
}

impl Error for CacheError {}

impl From<io::Error> for CacheError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PackError> for CacheError {
    fn from(error: PackError) -> Self {
        Self::Pack(error)
    }
}

impl From<serde_json::Error> for CacheError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serde(error)
    }
}

/// Signed/verifiable commit manifest (`ADR-006 §1`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CacheManifest {
    pub schema_version: u32,
    pub commit_sha: Option<String>,
    pub engine_digest: String,
    pub rulepack_digest: String,
    /// `RepoPath -> (unit_key_hex, unit_pack_digest_hex)`
    pub units: DetMap<RepoPath, (String, String)>,
    /// `CallableId_hex -> (summary_key_hex, summary_digest_hex, summary_pack_digest_hex)`
    pub summaries: DetMap<String, (String, String, String)>,
    /// Ordered `(pack_digest_hex, obj_digest_hex)` references for `UnitPack`s.
    #[serde(default)]
    pub unit_pack_refs: Vec<(String, String)>,
    /// `(pack_digest_hex, obj_digest_hex)` reference for a legacy single-pack `SummaryPack`.
    #[serde(default)]
    pub summary_pack_ref: Option<(String, String)>,
    /// Ordered `(pack_digest_hex, obj_digest_hex)` references for sharded `SummaryPack`s.
    #[serde(default)]
    pub summary_pack_refs: Vec<(String, String)>,
    /// Optional DSSE / Ed25519 signature envelope string.
    pub signature: Option<String>,
}

impl CacheManifest {
    pub fn manifest_digest(&self) -> ContentDigest {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let bytes = serde_json::to_vec(&unsigned).expect("CacheManifest serializes");
        ContentDigest::hash("fouine.manifest.v1", &[&bytes])
    }
}

/// Remote access policy enforcing `ADR-009 §4` (LSP & dev laptops strictly read-only on remote).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteAccess {
    ReadOnly,
    ReadWrite,
}

/// Validated remote CAS endpoint (`ADR-006 §2`): supports `hibou://`, `https://` Artifactory/OCI,
/// and `file://`, explicitly banning presigned S3 URLs!
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteEndpoint {
    HibouProxy { base_url: String },
    ArtifactoryOrOci { base_url: String },
    LocalMirror { root: PathBuf },
}

impl RemoteEndpoint {
    pub fn parse(uri: &str) -> Result<Self, CacheError> {
        let trimmed = uri.trim();
        // Reject presigned S3 / Azure SAS / GCS query credentials (`ADR-006`).
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("x-amz-signature=")
            || lower.contains("x-amz-credential=")
            || lower.contains("x-goog-signature=")
            || lower.contains("sig=") && lower.contains("sv=")
        {
            return Err(CacheError::ForbiddenPresignedUrl);
        }

        if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
            let scheme = scheme_raw.to_ascii_lowercase();
            match scheme.as_str() {
                "hibou" => {
                    let canonical = canonicalize_http_base("https", rest)?;
                    Ok(Self::HibouProxy {
                        base_url: canonical,
                    })
                }
                "https" | "http" => {
                    let canonical = canonicalize_http_base(&scheme, rest)?;
                    Ok(Self::ArtifactoryOrOci {
                        base_url: canonical,
                    })
                }
                "file" => {
                    if rest.is_empty() || rest.contains('?') || rest.contains('#') {
                        return Err(CacheError::InvalidRemoteEndpoint(
                            "file:// mirror URI must have a non-empty local path without query or fragment"
                                .into(),
                        ));
                    }
                    Ok(Self::LocalMirror {
                        root: PathBuf::from(rest),
                    })
                }
                _ => Err(CacheError::UnsupportedRemoteScheme(trimmed.to_string())),
            }
        } else {
            Err(CacheError::UnsupportedRemoteScheme(trimmed.to_string()))
        }
    }

    pub fn pack_url(
        &self,
        org: &str,
        repo: &str,
        digest: ContentDigest,
    ) -> Result<String, CacheError> {
        validate_slug_segment("org", org)?;
        validate_slug_segment("repo", repo)?;
        let hex = digest.to_hex();
        Ok(match self {
            Self::HibouProxy { base_url } => {
                format!("{base_url}/api/v1/orgs/github/{org}/repos/{repo}/fouine-cache/packs/{hex}")
            }
            Self::ArtifactoryOrOci { base_url } => {
                format!(
                    "{base_url}/fouine-cas/v1/{org}/{repo}/packs/b3/{}/{hex}.fpack",
                    &hex[..2]
                )
            }
            Self::LocalMirror { root } => root
                .join("packs")
                .join(&hex[..2])
                .join(format!("{hex}.fpack"))
                .display()
                .to_string(),
        })
    }
}

fn canonicalize_http_base(scheme: &str, after_scheme: &str) -> Result<String, CacheError> {
    if after_scheme.contains('?') || after_scheme.contains('#') {
        return Err(CacheError::InvalidRemoteEndpoint(
            "base URL must not include query parameters or fragments".into(),
        ));
    }
    let (authority, raw_path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if authority.contains('@') {
        return Err(CacheError::InvalidRemoteEndpoint(
            "remote URL must not embed userinfo credentials; use FOUINE_CACHE_READ_TOKEN / FOUINE_CACHE_WRITE_TOKEN"
                .into(),
        ));
    }
    if authority.is_empty() {
        return Err(CacheError::InvalidRemoteEndpoint(
            "remote URL host must not be empty".into(),
        ));
    }

    // Lowercase host and strip default ports (:443 for https, :80 for http) for canonical form.
    let canonical_authority = if authority.starts_with('[') {
        // IPv6 literal `[::1]:8080`
        let lower_auth = authority.to_ascii_lowercase();
        if scheme == "https" && lower_auth.ends_with("]:443") {
            lower_auth.trim_end_matches(":443").to_string()
        } else if scheme == "http" && lower_auth.ends_with("]:80") {
            lower_auth.trim_end_matches(":80").to_string()
        } else {
            lower_auth
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty()
            || port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return Err(CacheError::InvalidRemoteEndpoint(format!(
                "invalid host:port authority `{authority}`"
            )));
        }
        let lower_host = host.to_ascii_lowercase();
        if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
            lower_host
        } else {
            format!("{lower_host}:{port}")
        }
    } else {
        authority.to_ascii_lowercase()
    };

    let clean_path = raw_path.trim_end_matches('/');
    if clean_path
        .split('/')
        .any(|seg| seg == ".." || seg == "." || seg.contains('\\'))
    {
        return Err(CacheError::InvalidRemoteEndpoint(
            "remote URL base path must not contain `.` or `..` segments".into(),
        ));
    }

    Ok(format!("{scheme}://{canonical_authority}{clean_path}"))
}

pub(crate) fn validate_slug_segment(label: &str, value: &str) -> Result<(), CacheError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CacheError::InvalidRemoteEndpoint(format!(
            "invalid `{label}` identifier `{value}`: must match [A-Za-z0-9._-]+ and not be `.` or `..`"
        )));
    }
    Ok(())
}

pub(crate) fn encode_ref_segment(ref_or_sha: &str) -> Result<String, CacheError> {
    if ref_or_sha.is_empty()
        || ref_or_sha == "."
        || ref_or_sha == ".."
        || ref_or_sha.contains("..")
        || ref_or_sha.contains('\\')
        || ref_or_sha.contains('\0')
    {
        return Err(CacheError::InvalidRemoteEndpoint(format!(
            "invalid git ref or commit SHA `{ref_or_sha}`"
        )));
    }
    let mut encoded = String::with_capacity(ref_or_sha.len());
    for b in ref_or_sha.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            encoded.push(char::from(b));
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(encoded)
}

/// Cached file-stat fingerprint (`3.1`): avoids reading unchanged files from disk on warm scans.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StatEntry {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub len: u64,
    pub content_hash: [u8; 32],
}

/// Result of enforcing a local CAS disk budget via [`LocalCas::evict_to_max_bytes`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct CacheEvictionStats {
    pub evicted_files: usize,
    pub evicted_bytes: u64,
    pub remaining_bytes: u64,
}

fn is_temp_cache_name(name: &str) -> bool {
    name.starts_with(".tmp-") || name.contains(".tmp-")
}

/// Content-addressed local packfile store + typed UnitFacts/Summary/CST/IaC/Snapshot cache (`ADR-006`).
#[derive(Debug)]
pub struct LocalCas {
    root: PathBuf,
    summary_mem: Mutex<DetMap<ContentDigest, CallableSummary>>,
    unit_mem: Mutex<DetMap<ContentDigest, UnitFacts>>,
    cst_mem: Mutex<DetMap<ContentDigest, Vec<AstFindingCandidate>>>,
    summary_hydrated: std::sync::atomic::AtomicBool,
    unit_hydrated: std::sync::atomic::AtomicBool,
    cst_hydrated: std::sync::atomic::AtomicBool,
}

impl LocalCas {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            summary_mem: Mutex::new(DetMap::new()),
            unit_mem: Mutex::new(DetMap::new()),
            cst_mem: Mutex::new(DetMap::new()),
            summary_hydrated: std::sync::atomic::AtomicBool::new(false),
            unit_hydrated: std::sync::atomic::AtomicBool::new(false),
            cst_hydrated: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Default per-user local CAS directory (`${XDG_CACHE_HOME:-$HOME/.cache}/fouine/cas`).
    pub fn default_user_cache_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("fouine/cas");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".cache/fouine/cas");
        }
        std::env::temp_dir().join("fouine-cas")
    }

    pub fn has_summary_pack(&self) -> bool {
        self.root.join("summaries/latest.ptr").is_file()
    }

    pub fn has_unit_packs(&self) -> bool {
        self.root.join("units/latest.ptr").is_file()
    }

    /// Hydrates cached `SummaryPack` snapshots into `summary_mem` lazily in parallel across
    /// CPU cores without touching Stage 1 `unit_mem`.
    fn ensure_summary_hydrated(&self) {
        use rayon::prelude::*;

        if self.summary_hydrated.swap(true, Ordering::AcqRel) {
            return;
        }
        let summary_refs: Vec<(ContentDigest, ContentDigest)> = self
            .read_summary_pack_refs()
            .into_iter()
            .filter_map(|(p, o)| {
                let ph = ContentDigest::from_hex(&p).ok()?;
                let oh = ContentDigest::from_hex(&o).ok()?;
                Some((ph, oh))
            })
            .collect();

        let summary_chunks: Vec<Vec<(ContentDigest, CallableSummary)>> = summary_refs
            .par_iter()
            .filter_map(|&(pack_hash, obj_digest)| {
                let pack = self.get_pack(pack_hash).ok()?;
                let entries = Fpack::decode(&pack).ok()?;
                let bytes = entries.get(&obj_digest)?;
                rmp_serde::from_slice::<Vec<(ContentDigest, CallableSummary)>>(bytes).ok()
            })
            .collect();

        if !summary_chunks.is_empty() {
            let mut guard = self.summary_mem.lock().expect("summary_mem lock");
            for chunk in summary_chunks {
                for (k, v) in chunk {
                    guard.entry(k).or_insert(v);
                }
            }
        }
    }

    /// Hydrates cached `UnitPack` snapshots into `unit_mem` lazily in parallel across
    /// CPU cores without touching Stage 2 `summary_mem`.
    fn ensure_unit_hydrated(&self) {
        use rayon::prelude::*;

        if self.unit_hydrated.swap(true, Ordering::AcqRel) {
            return;
        }
        let unit_refs: Vec<(ContentDigest, ContentDigest)> =
            fs::read_to_string(self.root.join("units/latest.ptr"))
                .ok()
                .map(|pointer| {
                    pointer
                        .lines()
                        .filter_map(|line| {
                            let mut parts = line.split_whitespace();
                            let ph = ContentDigest::from_hex(parts.next()?).ok()?;
                            let oh = ContentDigest::from_hex(parts.next()?).ok()?;
                            Some((ph, oh))
                        })
                        .collect()
                })
                .unwrap_or_default();

        let unit_chunks: Vec<Vec<(ContentDigest, UnitFacts)>> = unit_refs
            .par_iter()
            .filter_map(|&(pack_hash, obj_digest)| {
                let pack = self.get_pack(pack_hash).ok()?;
                let entries = Fpack::decode(&pack).ok()?;
                let bytes = entries.get(&obj_digest)?;
                rmp_serde::from_slice::<Vec<(ContentDigest, UnitFacts)>>(bytes).ok()
            })
            .collect();

        if !unit_chunks.is_empty() {
            let mut guard = self.unit_mem.lock().expect("unit_mem lock");
            for chunk in unit_chunks {
                for (k, v) in chunk {
                    guard.entry(k).or_insert(v);
                }
            }
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn put_pack(&self, pack: &[u8]) -> Result<ContentDigest, CacheError> {
        Fpack::decode(pack)?;
        self.write_pack_atomic(pack)
    }

    fn write_pack_atomic(&self, pack: &[u8]) -> Result<ContentDigest, CacheError> {
        let digest = pack_digest(pack);
        let destination = self.pack_path(digest);
        if destination.exists() {
            self.verify_existing(&destination, digest)?;
            return Ok(digest);
        }

        let parent = destination.parent().expect("pack path has a parent");
        fs::create_dir_all(parent)?;
        let temp_path = parent.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(error) = write_new_file(&temp_path, pack) {
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }

        match fs::rename(&temp_path, &destination) {
            Ok(()) => Ok(digest),
            Err(_error) if destination.exists() => {
                let _ = fs::remove_file(&temp_path);
                self.verify_existing(&destination, digest)?;
                Ok(digest)
            }
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                Err(CacheError::Io(error))
            }
        }
    }

    pub fn get_pack(&self, digest: ContentDigest) -> Result<Vec<u8>, CacheError> {
        let path = self.pack_path(digest);
        let bytes = read_pack_file(path)?;
        if pack_digest(&bytes) != digest {
            return Err(CacheError::PackDigestMismatch);
        }
        Ok(bytes)
    }

    pub fn put_unit_facts(&self, key: ContentDigest, facts: &UnitFacts) -> Result<(), CacheError> {
        self.ensure_unit_hydrated();
        self.unit_mem
            .lock()
            .expect("unit_mem lock")
            .insert(key, facts.clone());
        Ok(())
    }

    pub fn get_unit_facts(&self, key: ContentDigest) -> Option<UnitFacts> {
        self.ensure_unit_hydrated();
        self.unit_mem
            .lock()
            .expect("unit_mem lock")
            .get(&key)
            .cloned()
    }

    /// Flushes all in-memory `UnitFacts` into deterministically chunked zstd-compressed
    /// `UnitPack`s in parallel (`~4 MiB` uncompressed chunk target, `ADR-006 §1`).
    pub fn flush_unit_pack(&self) -> Result<Option<ContentDigest>, CacheError> {
        self.ensure_unit_hydrated();
        let guard = self.unit_mem.lock().expect("unit_mem lock");
        if guard.is_empty() {
            return Ok(None);
        }
        let all_items: Vec<(ContentDigest, &UnitFacts)> =
            guard.iter().map(|(k, v)| (*k, v)).collect();
        let res = self.write_unit_pack_slices(&all_items);
        drop(guard);
        res
    }

    /// Encodes and flushes `(key, &UnitFacts)` pairs directly to chunked `.fpack` shards
    /// without cloning `UnitFacts` into `self.unit_mem` (used on cold/full cache population).
    pub fn flush_unit_facts_borrowed(
        &self,
        items: &[(ContentDigest, &UnitFacts)],
    ) -> Result<Option<ContentDigest>, CacheError> {
        if items.is_empty() {
            return Ok(None);
        }
        let mut sorted: Vec<(ContentDigest, &UnitFacts)> = items.to_vec();
        sorted.sort_by_key(|a| a.0);
        let res = self.write_unit_pack_slices(&sorted)?;
        // `write_unit_pack_slices` replaces `units/latest.ptr` without mutating `unit_mem`,
        // so clear `unit_hydrated` so any later in-process lookup reloads the written packs.
        self.unit_hydrated.store(false, Ordering::Release);
        Ok(res)
    }

    fn write_unit_pack_slices(
        &self,
        all_items: &[(ContentDigest, &UnitFacts)],
    ) -> Result<Option<ContentDigest>, CacheError> {
        use rayon::prelude::*;

        if all_items.is_empty() {
            return Ok(None);
        }
        const CHUNK_UNITS: usize = 256;
        let chunks: Vec<&[(ContentDigest, &UnitFacts)]> = all_items.chunks(CHUNK_UNITS).collect();
        let encoded: Result<Vec<(ContentDigest, ContentDigest)>, CacheError> = chunks
            .par_iter()
            .map(|chunk| {
                let bytes = rmp_serde::to_vec(chunk)
                    .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
                let obj_digest = object_digest(&bytes);
                let mut entries = PackEntries::new();
                entries.insert(obj_digest, bytes);
                let pack = Fpack::encode_zstd(entries)?;
                let pack_hash = self.write_pack_atomic(&pack)?;
                Ok((pack_hash, obj_digest))
            })
            .collect();

        let refs = encoded?;
        let mut ptr_lines = String::new();
        let mut last_pack = None;
        for (pack_hash, obj_digest) in refs {
            ptr_lines.push_str(&format!("{} {}\n", pack_hash.to_hex(), obj_digest.to_hex()));
            last_pack = Some(pack_hash);
        }

        let dir = self.root.join("units");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("latest.ptr"), ptr_lines)?;
        Ok(last_pack)
    }

    /// Drops in-memory Stage 1 unit/CST maps once Stage 1 packs are flushed to disk,
    /// resetting hydration flags so subsequent lookups re-hydrate cleanly from disk.
    pub fn clear_in_memory_stage1_caches(&self) {
        {
            let mut unit_guard = self.unit_mem.lock().expect("unit_mem lock");
            unit_guard.clear();
            self.unit_hydrated.store(false, Ordering::Release);
        }
        {
            let mut cst_guard = self.cst_mem.lock().expect("cst_mem lock");
            cst_guard.clear();
            self.cst_hydrated.store(false, Ordering::Release);
        }
    }

    /// Drops in-memory Stage 2 summary map once `SummaryPack`s are flushed to disk,
    /// resetting `summary_hydrated` so subsequent lookups re-hydrate cleanly from disk.
    pub fn clear_in_memory_summary_cache(&self) {
        let mut summary_guard = self.summary_mem.lock().expect("summary_mem lock");
        summary_guard.clear();
        self.summary_hydrated.store(false, Ordering::Release);
    }

    /// Flushes all in-memory summaries into deterministically chunked zstd-compressed
    /// `SummaryPack`s (`ADR-006 §1`). Keeps single-pack 2-line `latest.ptr` for `<= 16_384` entries
    /// and shards into parallel `<= 16_384`-entry `.fpack` files above that so large repos never
    /// exceed `MAX_PACK_BYTES`.
    pub fn flush_summary_pack(&self) -> Result<Option<ContentDigest>, CacheError> {
        use rayon::prelude::*;

        self.ensure_summary_hydrated();
        let guard = self.summary_mem.lock().expect("summary_mem lock");
        if guard.is_empty() {
            return Ok(None);
        }
        let pairs: Vec<(ContentDigest, &CallableSummary)> =
            guard.iter().map(|(k, v)| (*k, v)).collect();

        const CHUNK_SUMMARIES: usize = 16_384;
        if pairs.len() <= CHUNK_SUMMARIES {
            let bytes = rmp_serde::to_vec(&pairs)
                .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
            drop(guard);

            let obj_digest = object_digest(&bytes);
            let mut entries = PackEntries::new();
            entries.insert(obj_digest, bytes);
            let pack = Fpack::encode_zstd(entries)?;
            let pack_hash = self.write_pack_atomic(&pack)?;

            let dir = self.root.join("summaries");
            fs::create_dir_all(&dir)?;
            fs::write(
                dir.join("latest.ptr"),
                format!("{}\n{}\n", pack_hash.to_hex(), obj_digest.to_hex()),
            )?;
            return Ok(Some(pack_hash));
        }

        let chunks: Vec<&[(ContentDigest, &CallableSummary)]> =
            pairs.chunks(CHUNK_SUMMARIES).collect();
        let encoded: Result<Vec<(ContentDigest, ContentDigest)>, CacheError> = chunks
            .par_iter()
            .map(|chunk| {
                let bytes = rmp_serde::to_vec(chunk)
                    .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
                let obj_digest = object_digest(&bytes);
                let mut entries = PackEntries::new();
                entries.insert(obj_digest, bytes);
                let pack = Fpack::encode_zstd(entries)?;
                let pack_hash = self.write_pack_atomic(&pack)?;
                Ok((pack_hash, obj_digest))
            })
            .collect();
        drop(guard);

        let refs = encoded?;
        let mut ptr_lines = String::new();
        let mut last_pack = None;
        for (pack_hash, obj_digest) in refs {
            ptr_lines.push_str(&format!("{} {}\n", pack_hash.to_hex(), obj_digest.to_hex()));
            last_pack = Some(pack_hash);
        }

        let dir = self.root.join("summaries");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("latest.ptr"), ptr_lines)?;
        Ok(last_pack)
    }

    fn write_zst_blob_atomic(&self, path: &Path, raw: &[u8]) -> Result<(), CacheError> {
        let compressed = zstd::bulk::compress(raw, 3)
            .map_err(|e| CacheError::Http(format!("zstd compress error: {e}")))?;
        let hash = blake3::hash(&compressed);
        let mut framed = Vec::with_capacity(compressed.len() + 32);
        framed.extend_from_slice(&compressed);
        framed.extend_from_slice(hash.as_bytes());

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(err) = fs::write(&tmp, &framed) {
            let _ = fs::remove_file(&tmp);
            return Err(CacheError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(CacheError::Io(err));
        }
        Ok(())
    }

    /// Reads, verifies the trailing BLAKE3 digest, and zstd-decompresses a cache blob.
    pub fn read_zst_blob_verified(&self, path: &Path) -> Option<Vec<u8>> {
        let bytes = fs::read(path).ok()?;
        if bytes.len() < 32 {
            return None;
        }
        let (body, footer) = bytes.split_at(bytes.len() - 32);
        if blake3::hash(body).as_bytes() != footer {
            return None;
        }
        zstd::stream::decode_all(body).ok()
    }

    /// Loads the local file-stat fingerprint cache (`3.1`).
    pub fn load_stat_cache(&self) -> DetMap<String, StatEntry> {
        let path = self.root.join("stat_index.zst");
        self.read_zst_blob_verified(&path)
            .and_then(|raw| rmp_serde::from_slice::<Vec<(String, StatEntry)>>(&raw).ok())
            .map(|pairs| pairs.into_iter().collect())
            .unwrap_or_default()
    }

    /// Atomically persists the file-stat fingerprint cache (`3.1`).
    pub fn save_stat_cache(&self, map: &DetMap<String, StatEntry>) -> Result<(), CacheError> {
        let pairs: Vec<(&String, &StatEntry)> = map.iter().collect();
        let raw = rmp_serde::to_vec(&pairs)
            .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
        self.write_zst_blob_atomic(&self.root.join("stat_index.zst"), &raw)
    }

    /// Looks up a compact Merkle-keyed full workspace scan snapshot (`3.2`).
    pub fn get_workspace_snapshot(&self, key: ContentDigest) -> Option<Vec<u8>> {
        let hex = key.to_hex();
        let path = self
            .root
            .join("snapshots")
            .join(&hex[..2])
            .join(format!("{hex}.zst"));
        self.read_zst_blob_verified(&path)
    }

    /// Stores a compact Merkle-keyed full workspace scan snapshot (`3.2`).
    pub fn put_workspace_snapshot(
        &self,
        key: ContentDigest,
        payload: &[u8],
    ) -> Result<(), CacheError> {
        let hex = key.to_hex();
        let path = self
            .root
            .join("snapshots")
            .join(&hex[..2])
            .join(format!("{hex}.zst"));
        self.write_zst_blob_atomic(&path, payload)
    }

    /// Looks up cached evaluated IaC `UnitFacts` keyed by `(engine, rpack, sorted iac inputs)` (`3.3`).
    pub fn get_iac_units(&self, key: ContentDigest) -> Option<Vec<UnitFacts>> {
        let hex = key.to_hex();
        let path = self
            .root
            .join("iac")
            .join(&hex[..2])
            .join(format!("{hex}.zst"));
        let raw = self.read_zst_blob_verified(&path)?;
        rmp_serde::from_slice(&raw).ok()
    }

    /// Persists evaluated IaC `UnitFacts` keyed by `(engine, rpack, sorted iac inputs)` (`3.3`).
    pub fn put_iac_units(&self, key: ContentDigest, units: &[UnitFacts]) -> Result<(), CacheError> {
        let raw = rmp_serde::to_vec(units)
            .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
        let hex = key.to_hex();
        let path = self
            .root
            .join("iac")
            .join(&hex[..2])
            .join(format!("{hex}.zst"));
        self.write_zst_blob_atomic(&path, &raw)
    }

    fn ensure_cst_hydrated(&self) {
        if self.cst_hydrated.swap(true, Ordering::AcqRel) {
            return;
        }
        let path = self.root.join("cst/latest.zst");
        if let Some(raw) = self.read_zst_blob_verified(&path)
            && let Ok(pairs) =
                rmp_serde::from_slice::<Vec<(ContentDigest, Vec<AstFindingCandidate>)>>(&raw)
        {
            let mut guard = self.cst_mem.lock().expect("cst_mem lock");
            for (k, v) in pairs {
                guard.entry(k).or_insert(v);
            }
        }
    }

    /// Looks up cached per-unit CST findings (`3.2`).
    pub fn get_cst_findings(&self, key: ContentDigest) -> Option<Vec<AstFindingCandidate>> {
        self.ensure_cst_hydrated();
        self.cst_mem
            .lock()
            .expect("cst_mem lock")
            .get(&key)
            .cloned()
    }

    /// Records per-unit CST findings in memory (`3.2`).
    pub fn put_cst_findings(&self, key: ContentDigest, findings: Vec<AstFindingCandidate>) {
        self.ensure_cst_hydrated();
        self.cst_mem
            .lock()
            .expect("cst_mem lock")
            .insert(key, findings);
    }

    /// Atomically flushes the per-unit CST finding cache (`3.2`).
    pub fn flush_cst_pack(&self) -> Result<(), CacheError> {
        self.ensure_cst_hydrated();
        let guard = self.cst_mem.lock().expect("cst_mem lock");
        if guard.is_empty() {
            return Ok(());
        }
        let pairs: Vec<(ContentDigest, &Vec<AstFindingCandidate>)> =
            guard.iter().map(|(k, v)| (*k, v)).collect();
        let raw = rmp_serde::to_vec(&pairs)
            .map_err(|e| CacheError::Http(format!("msgpack encode error: {e}")))?;
        drop(guard);
        self.write_zst_blob_atomic(&self.root.join("cst/latest.zst"), &raw)
    }

    pub fn save_manifest(
        &self,
        name: &str,
        manifest: &CacheManifest,
    ) -> Result<ContentDigest, CacheError> {
        let safe_name = encode_ref_segment(name)?;
        let dir = self.root.join("manifests");
        fs::create_dir_all(&dir)?;
        let bytes = serde_json::to_vec_pretty(manifest)?;
        let path = dir.join(format!("{safe_name}.manifest.json"));
        fs::write(path, &bytes)?;
        Ok(manifest.manifest_digest())
    }

    pub fn load_manifest(&self, name: &str) -> Result<CacheManifest, CacheError> {
        let safe_name = encode_ref_segment(name)?;
        let path = self
            .root
            .join("manifests")
            .join(format!("{safe_name}.manifest.json"));
        let bytes = fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn read_unit_pack_refs(&self) -> Vec<(String, String)> {
        fs::read_to_string(self.root.join("units/latest.ptr"))
            .map(|s| {
                s.lines()
                    .filter_map(|l| {
                        let mut p = l.split_whitespace();
                        Some((p.next()?.to_string(), p.next()?.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn read_summary_pack_ref(&self) -> Option<(String, String)> {
        let refs = self.read_summary_pack_refs();
        if refs.len() == 1 {
            refs.into_iter().next()
        } else {
            None
        }
    }

    pub fn read_summary_pack_refs(&self) -> Vec<(String, String)> {
        let Ok(pointer) = fs::read_to_string(self.root.join("summaries/latest.ptr")) else {
            return Vec::new();
        };
        parse_summary_ptr_hex(&pointer)
    }

    pub fn install_pack_refs(
        &self,
        unit_refs: &[(String, String)],
        summary_ref: Option<&(String, String)>,
    ) -> Result<(), CacheError> {
        self.install_pack_refs_all(unit_refs, &[], summary_ref)
    }

    pub fn install_pack_refs_all(
        &self,
        unit_refs: &[(String, String)],
        summary_refs: &[(String, String)],
        legacy_summary_ref: Option<&(String, String)>,
    ) -> Result<(), CacheError> {
        if !unit_refs.is_empty() {
            let dir = self.root.join("units");
            fs::create_dir_all(&dir)?;
            let mut body = String::new();
            for (p, o) in unit_refs {
                body.push_str(&format!("{p} {o}\n"));
            }
            fs::write(dir.join("latest.ptr"), body)?;
        }
        if !summary_refs.is_empty() {
            let dir = self.root.join("summaries");
            fs::create_dir_all(&dir)?;
            let body = if summary_refs.len() == 1 {
                format!("{}\n{}\n", summary_refs[0].0, summary_refs[0].1)
            } else {
                let mut s = String::new();
                for (p, o) in summary_refs {
                    s.push_str(&format!("{p} {o}\n"));
                }
                s
            };
            fs::write(dir.join("latest.ptr"), body)?;
        } else if let Some((p, o)) = legacy_summary_ref {
            let dir = self.root.join("summaries");
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("latest.ptr"), format!("{p}\n{o}\n"))?;
        }
        // Reset hydration flags so next lookup loads the newly installed remote packs!
        self.summary_hydrated.store(false, Ordering::Release);
        self.unit_hydrated.store(false, Ordering::Release);
        Ok(())
    }

    /// Mirrors packs to/from a `file://` remote endpoint enforcing `RemoteAccess`.
    pub fn sync_to_local_mirror(
        &self,
        mirror_root: &Path,
        access: RemoteAccess,
    ) -> Result<usize, CacheError> {
        if access == RemoteAccess::ReadOnly {
            return Err(CacheError::ReadOnlyRemote);
        }
        let remote = LocalCas::new(mirror_root);
        let packs_dir = self.root.join("packs");
        if !packs_dir.exists() {
            return Ok(0);
        }
        let mut count = 0;
        for bucket in fs::read_dir(&packs_dir)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(bucket.path())? {
                let file = file?;
                if file.path().extension().and_then(|e| e.to_str()) == Some("fpack") {
                    let bytes = read_pack_file(file.path())?;
                    remote.put_pack(&bytes)?;
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Inspects local CAS summary stats (`fouine cache inspect`).
    pub fn inspect_stats(&self) -> Result<(usize, u64), CacheError> {
        let packs_dir = self.root.join("packs");
        if !packs_dir.exists() {
            return Ok((0, 0));
        }
        let mut pack_count = 0usize;
        let mut total_bytes = 0u64;
        for bucket in fs::read_dir(&packs_dir)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(bucket.path())? {
                let file = file?;
                if file.path().extension().and_then(|e| e.to_str()) == Some("fpack") {
                    pack_count += 1;
                    total_bytes += file.metadata()?.len();
                }
            }
        }
        Ok((pack_count, total_bytes))
    }

    /// Computes total on-disk bytes for non-temporary cache artifacts managed by `LocalCas`.
    pub fn total_cache_bytes(&self) -> Result<u64, CacheError> {
        fn sum_dir(dir: &Path, total: &mut u64) -> Result<(), CacheError> {
            let entries = match fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(CacheError::Io(err)),
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(CacheError::Io(err)),
                };
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if is_temp_cache_name(name) {
                    continue;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(CacheError::Io(err)),
                };
                if meta.file_type().is_dir() {
                    sum_dir(&path, total)?;
                } else if meta.file_type().is_file() {
                    *total = total.saturating_add(meta.len());
                }
            }
            Ok(())
        }

        let mut total = 0u64;
        for sub in [
            "packs",
            "snapshots",
            "iac",
            "cst",
            "units",
            "summaries",
            "manifests",
        ] {
            sum_dir(&self.root.join(sub), &mut total)?;
        }
        let stat_index = self.root.join("stat_index.zst");
        match fs::symlink_metadata(&stat_index) {
            Ok(meta) if meta.file_type().is_file() => {
                total = total.saturating_add(meta.len());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(CacheError::Io(err)),
        }
        Ok(total)
    }

    /// Evicts oldest non-temporary cached artifacts until `total_cache_bytes() <= max_bytes`
    /// or no evictable files remain. Unpinned artifacts are always evicted before `.fpack`
    /// files referenced by `units/latest.ptr`, `summaries/latest.ptr`, or `manifests/`.
    pub fn evict_to_max_bytes(&self, max_bytes: u64) -> Result<CacheEvictionStats, CacheError> {
        let initial_bytes = self.total_cache_bytes()?;
        if initial_bytes <= max_bytes {
            return Ok(CacheEvictionStats {
                evicted_files: 0,
                evicted_bytes: 0,
                remaining_bytes: initial_bytes,
            });
        }

        let mut unit_pinned = fouine_core::DetSet::new();
        for (pack_hex, _) in self.read_unit_pack_refs() {
            if let Ok(digest) = ContentDigest::from_hex(&pack_hex) {
                unit_pinned.insert(digest);
            }
        }
        let mut summary_pinned = fouine_core::DetSet::new();
        for (pack_hex, _) in self.read_summary_pack_refs() {
            if let Ok(digest) = ContentDigest::from_hex(&pack_hex) {
                summary_pinned.insert(digest);
            }
        }
        let mut pinned = unit_pinned.clone();
        pinned.extend(summary_pinned.iter().copied());
        if let Ok(entries) = fs::read_dir(self.root.join("manifests")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(bytes) = fs::read(&path)
                    && let Ok(manifest) = serde_json::from_slice::<CacheManifest>(&bytes)
                {
                    for (pack_hex, _) in manifest.unit_pack_refs {
                        if let Ok(d) = ContentDigest::from_hex(&pack_hex) {
                            pinned.insert(d);
                        }
                    }
                    for (pack_hex, _) in manifest.summary_pack_refs {
                        if let Ok(d) = ContentDigest::from_hex(&pack_hex) {
                            pinned.insert(d);
                        }
                    }
                    if let Some((pack_hex, _)) = manifest.summary_pack_ref
                        && let Ok(d) = ContentDigest::from_hex(&pack_hex)
                    {
                        pinned.insert(d);
                    }
                }
            }
        }

        #[derive(Eq, PartialEq)]
        struct Candidate {
            is_pinned: bool,
            modified: std::time::SystemTime,
            path: PathBuf,
            len: u64,
            pack_digest: Option<ContentDigest>,
        }

        let mut candidates = Vec::new();
        for (sub, ext, check_pinned) in [
            ("packs", "fpack", true),
            ("snapshots", "zst", false),
            ("iac", "zst", false),
        ] {
            let dir = self.root.join(sub);
            let buckets = match fs::read_dir(&dir) {
                Ok(b) => b,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(CacheError::Io(err)),
            };
            for bucket in buckets {
                let bucket = match bucket {
                    Ok(b) => b,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(CacheError::Io(err)),
                };
                let bpath = bucket.path();
                if !bucket.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let files = match fs::read_dir(&bpath) {
                    Ok(f) => f,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(CacheError::Io(err)),
                };
                for file in files {
                    let file = match file {
                        Ok(f) => f,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(CacheError::Io(err)),
                    };
                    let path = file.path();
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if is_temp_cache_name(name)
                        || path.extension().and_then(|e| e.to_str()) != Some(ext)
                    {
                        continue;
                    }
                    let meta = match fs::symlink_metadata(&path) {
                        Ok(m) if m.file_type().is_file() => m,
                        Ok(_) => continue,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(CacheError::Io(err)),
                    };
                    let digest = if check_pinned {
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .and_then(|stem| ContentDigest::from_hex(stem).ok())
                    } else {
                        None
                    };
                    let is_pinned = digest.is_some_and(|d| pinned.contains(&d));
                    let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                    candidates.push(Candidate {
                        is_pinned,
                        modified,
                        path,
                        len: meta.len(),
                        pack_digest: digest,
                    });
                }
            }
        }

        // Unpinned before pinned, oldest modified first, deterministic path tie-break.
        candidates.sort_by(|a, b| {
            a.is_pinned
                .cmp(&b.is_pinned)
                .then_with(|| a.modified.cmp(&b.modified))
                .then_with(|| a.path.cmp(&b.path))
        });

        let mut remaining = initial_bytes;
        let mut evicted_files = 0usize;
        let mut evicted_bytes = 0u64;
        let mut evicted_unit_ptr = false;
        let mut evicted_summary_ptr = false;

        for cand in candidates {
            if remaining <= max_bytes {
                break;
            }
            match fs::remove_file(&cand.path) {
                Ok(()) => {
                    evicted_files += 1;
                    evicted_bytes = evicted_bytes.saturating_add(cand.len);
                    remaining = remaining.saturating_sub(cand.len);
                    if let Some(d) = cand.pack_digest {
                        if unit_pinned.contains(&d) {
                            evicted_unit_ptr = true;
                        }
                        if summary_pinned.contains(&d) {
                            evicted_summary_ptr = true;
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    remaining = remaining.saturating_sub(cand.len);
                }
                Err(err) => return Err(CacheError::Io(err)),
            }
        }

        if evicted_unit_ptr {
            let ptr = self.root.join("units/latest.ptr");
            if let Ok(meta) = fs::symlink_metadata(&ptr) {
                remaining = remaining.saturating_sub(meta.len());
            }
            let _ = fs::remove_file(&ptr);
            self.unit_hydrated.store(false, Ordering::Release);
        }
        if evicted_summary_ptr {
            let ptr = self.root.join("summaries/latest.ptr");
            if let Ok(meta) = fs::symlink_metadata(&ptr) {
                remaining = remaining.saturating_sub(meta.len());
            }
            let _ = fs::remove_file(&ptr);
            self.summary_hydrated.store(false, Ordering::Release);
        }

        Ok(CacheEvictionStats {
            evicted_files,
            evicted_bytes,
            remaining_bytes: remaining,
        })
    }

    /// Garbage-collects unreferenced `.fpack` files (`fouine cache gc`).
    pub fn gc_unreferenced(
        &self,
        referenced: &fouine_core::DetSet<ContentDigest>,
    ) -> Result<usize, CacheError> {
        let packs_dir = self.root.join("packs");
        if !packs_dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for bucket in fs::read_dir(&packs_dir)? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(bucket.path())? {
                let file = file?;
                let path = file.path();
                if path.extension().and_then(|e| e.to_str()) == Some("fpack")
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    && let Ok(digest) = ContentDigest::from_hex(stem)
                    && !referenced.contains(&digest)
                {
                    fs::remove_file(path)?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    fn pack_path(&self, digest: ContentDigest) -> PathBuf {
        let hex = digest.to_hex();
        self.root
            .join("packs")
            .join(&hex[..2])
            .join(format!("{hex}.fpack"))
    }

    fn verify_existing(&self, path: &Path, digest: ContentDigest) -> Result<(), CacheError> {
        let bytes = read_pack_file(path)?;
        if pack_digest(&bytes) != digest {
            return Err(CacheError::PackDigestMismatch);
        }
        Ok(())
    }

    pub fn previous_summary_digests(&self) -> DetMap<CallableId, ContentDigest> {
        self.ensure_summary_hydrated();
        let guard = self.summary_mem.lock().expect("summary_mem lock");
        let mut map = DetMap::new();
        for summary in guard.values() {
            if let Some(cid) = summary.callable_id {
                map.insert(cid, summary.semantic_digest());
            }
        }
        map
    }
}

impl SummaryCache for LocalCas {
    fn get_summary(&self, key: &ContentDigest) -> Option<CallableSummary> {
        self.ensure_summary_hydrated();
        self.summary_mem
            .lock()
            .expect("summary_mem lock")
            .get(key)
            .cloned()
    }

    fn put_summary(&self, key: ContentDigest, summary: &CallableSummary) {
        self.ensure_summary_hydrated();
        self.summary_mem
            .lock()
            .expect("summary_mem lock")
            .insert(key, summary.clone());
    }
}

pub fn pack_digest(bytes: &[u8]) -> ContentDigest {
    ContentDigest::hash("fouine.fpack.v1", &[bytes])
}

fn parse_summary_ptr_hex(pointer: &str) -> Vec<(String, String)> {
    let trimmed: Vec<&str> = pointer
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if trimmed.iter().any(|l| l.contains(char::is_whitespace)) {
        trimmed
            .iter()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                Some((parts.next()?.to_string(), parts.next()?.to_string()))
            })
            .collect()
    } else if trimmed.len() >= 2 {
        vec![(trimmed[0].to_string(), trimmed[1].to_string())]
    } else {
        Vec::new()
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn read_pack_file(path: impl AsRef<Path>) -> Result<Vec<u8>, CacheError> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_PACK_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACK_BYTES {
        return Err(CacheError::Pack(PackError::PackTooLarge));
    }
    Fpack::decode(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> PackEntries {
        [
            (
                object_digest(b"unit facts payload"),
                b"unit facts payload".to_vec(),
            ),
            (
                object_digest(b"summary payload"),
                b"summary payload".to_vec(),
            ),
        ]
        .into()
    }

    #[test]
    fn zstd_and_raw_packs_round_trip_canonically() {
        let e = entries();
        let z1 = Fpack::encode_zstd(e.clone()).unwrap();
        let z2 = Fpack::encode_zstd(e.clone()).unwrap();
        assert_eq!(z1, z2);
        assert_eq!(Fpack::decode(&z1).unwrap(), e);

        let raw = Fpack::encode(e.clone()).unwrap();
        assert_eq!(Fpack::decode(&raw).unwrap(), e);
    }

    #[test]
    fn remote_endpoint_rejects_presigned_s3_urls_and_enforces_read_only() {
        let presigned =
            "https://bucket.s3.amazonaws.com/k?X-Amz-Algorithm=AWS4&X-Amz-Signature=deadbeef";
        assert!(matches!(
            RemoteEndpoint::parse(presigned),
            Err(CacheError::ForbiddenPresignedUrl)
        ));

        let hibou = RemoteEndpoint::parse("hibou://Hibou.Example.COM:443/").unwrap();
        assert_eq!(
            hibou,
            RemoteEndpoint::HibouProxy {
                base_url: "https://hibou.example.com".into()
            }
        );
        assert!(
            hibou
                .pack_url("hibouhq", "hibou", ContentDigest::zero())
                .unwrap()
                .contains("/fouine-cache/packs/")
        );

        let art = RemoteEndpoint::parse("HTTPS://Artifactory.Corp.Internal:443/artifactory/sec/")
            .unwrap();
        assert_eq!(
            art,
            RemoteEndpoint::ArtifactoryOrOci {
                base_url: "https://artifactory.corp.internal/artifactory/sec".into()
            }
        );
        assert!(
            art.pack_url("hibouhq", "hibou", ContentDigest::zero())
                .unwrap()
                .contains("/fouine-cas/v1/hibouhq/hibou/packs/b3/00/")
        );

        // Embedded userinfo credentials, empty host, query/fragment, and path traversal must fail!
        assert!(matches!(
            RemoteEndpoint::parse("https://user:secret@artifactory.corp.internal/sec"),
            Err(CacheError::InvalidRemoteEndpoint(_))
        ));
        assert!(matches!(
            RemoteEndpoint::parse("https://"),
            Err(CacheError::InvalidRemoteEndpoint(_))
        ));
        assert!(matches!(
            RemoteEndpoint::parse("https://artifactory.corp.internal/sec?foo=bar"),
            Err(CacheError::InvalidRemoteEndpoint(_))
        ));
        assert!(
            art.pack_url("../admin", "hibou", ContentDigest::zero())
                .is_err()
        );
    }

    #[test]
    fn pack_reader_rejects_corruption_and_bounds() {
        let mut pack = Fpack::encode_zstd(entries()).unwrap();
        let last = pack.len() - 1;
        pack[last] ^= 0x80;
        assert!(matches!(
            Fpack::decode(&pack),
            Err(PackError::InvalidFooter)
        ));
    }

    #[test]
    fn clear_stage1_caches_rehydrates_unit_and_cst_packs_from_disk() {
        let dir =
            std::env::temp_dir().join(format!("fouine-cache-rehydrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cas = LocalCas::new(&dir);

        let path = RepoPath::new("src/demo.c").unwrap();
        let ukey = ContentDigest::hash("test.unit", &[b"demo"]);
        let facts = fouine_ir::UnitFacts {
            file_id: fouine_core::FileId::from_path(&path),
            path: path.clone(),
            language: fouine_ir::LanguageId::C,
            content_digest: ukey,
            declarations: Vec::new(),
            imports: fouine_ir::ImportScope::default(),
            callables: fouine_core::DetMap::new(),
            resources: Vec::new(),
            suppressions: Vec::new(),
            invalid_suppression_lines: Vec::new(),
            ast_findings: Vec::new(),
            spans: fouine_ir::SpanTable::default(),
            skipped: None,
            boundary_notices: Vec::new(),
        };
        cas.put_unit_facts(ukey, &facts).unwrap();
        cas.flush_unit_pack().unwrap();

        let ckey = ContentDigest::hash("test.cst", &[b"demo"]);
        let cands = vec![AstFindingCandidate {
            rule_id: "custom/test".into(),
            message: "msg".into(),
            callable_qname: "<cst:src/demo.c>".into(),
            span: fouine_ir::SourceSpan::new(0, 4),
            normalized_match: "test".into(),
            origin: None,
            dependencies: None,
        }];
        cas.put_cst_findings(ckey, cands.clone());
        cas.flush_cst_pack().unwrap();

        cas.clear_in_memory_stage1_caches();
        assert_eq!(cas.get_unit_facts(ukey).as_ref(), Some(&facts));
        assert_eq!(cas.get_cst_findings(ckey).as_ref(), Some(&cands));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_shard_summary_pack_refs_round_trip_and_borrowed_flush_rehydrates() {
        let dir =
            std::env::temp_dir().join(format!("fouine-cache-multi-sum-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cas = LocalCas::new(&dir);

        let path = RepoPath::new("src/demo.c").unwrap();
        let ukey = ContentDigest::hash("test.unit", &[b"borrowed"]);
        let facts = fouine_ir::UnitFacts {
            file_id: fouine_core::FileId::from_path(&path),
            path: path.clone(),
            language: fouine_ir::LanguageId::C,
            content_digest: ukey,
            declarations: Vec::new(),
            imports: fouine_ir::ImportScope::default(),
            callables: fouine_core::DetMap::new(),
            resources: Vec::new(),
            suppressions: Vec::new(),
            invalid_suppression_lines: Vec::new(),
            ast_findings: Vec::new(),
            spans: fouine_ir::SpanTable::default(),
            skipped: None,
            boundary_notices: Vec::new(),
        };
        assert!(!cas.has_unit_packs());
        cas.flush_unit_facts_borrowed(&[(ukey, &facts)]).unwrap();
        assert!(cas.has_unit_packs());
        assert_eq!(cas.get_unit_facts(ukey).as_ref(), Some(&facts));

        let sum_refs = vec![
            (
                ContentDigest::hash("pack.1", &[b"p1"]).to_hex(),
                ContentDigest::hash("obj.1", &[b"o1"]).to_hex(),
            ),
            (
                ContentDigest::hash("pack.2", &[b"p2"]).to_hex(),
                ContentDigest::hash("obj.2", &[b"o2"]).to_hex(),
            ),
        ];
        cas.install_pack_refs_all(&[], &sum_refs, None).unwrap();
        assert_eq!(cas.read_summary_pack_refs(), sum_refs);
        assert_eq!(cas.read_summary_pack_ref(), None);

        let _ = fs::remove_dir_all(&dir);
    }
}

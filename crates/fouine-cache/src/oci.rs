#![forbid(unsafe_code)]

//! Pure-Rust OCI Distribution v2 rulepack client & stateless blob cache (`ADR-014 §4`).
//!
//! Speaks standard OCI v2 over `rustls` (`ureq`) with zero forge-specific APIs, working
//! identically across GitHub (`ghcr.io`), GitLab (`registry.gitlab.com`), Codeberg
//! (`codeberg.org`), self-hosted Forgejo / Gitea, Artifactory, Harbor, and Nexus.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::Agent;

use fouine_core::DetMap;

use crate::CacheError;

pub use fouine_core::MAX_RPACK_BYTES;

pub fn read_rpack(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_RPACK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RPACK_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "encoded rulepack exceeds 16 MiB",
        ));
    }
    Ok(bytes)
}
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const FOUINE_RPACK_MEDIA_TYPE: &str = "application/vnd.hibou.fouine.rpack.v2+zstd";
pub const FOUINE_TESTS_MEDIA_TYPE: &str = "application/vnd.hibou.fouine.tests.v2+zstd";
pub const FOUINE_CONFIG_MEDIA_TYPE: &str = "application/vnd.hibou.fouine.rpack.config.v2+json";

pub const ANN_VERSION: &str = "org.opencontainers.image.version";
pub const ANN_SOURCE: &str = "org.opencontainers.image.source";
pub const ANN_FORMAT_VERSION: &str = "dev.hibou.fouine.rpack.format_version";
pub const ANN_MIN_ENGINE_VERSION: &str = "dev.hibou.fouine.min_engine_version";
pub const ANN_SIGNATURE: &str = "dev.hibou.fouine.signature";
pub const ANN_MANIFEST_SIGNATURE: &str = "dev.hibou.fouine.manifest_signature";
pub const ANN_TESTS_SHA256: &str = "dev.hibou.fouine.tests_sha256";
pub const ANN_PUBLISHER: &str = "dev.hibou.fouine.publisher";
pub const ANN_NAMESPACE: &str = "dev.hibou.fouine.namespace";
pub const ANN_REGISTRY: &str = "dev.hibou.fouine.registry";
pub const ANN_KEY_ID: &str = "dev.hibou.fouine.key_id";
pub const ANN_EXPIRES_AT: &str = "dev.hibou.fouine.expires_at";
pub const ANN_SNAPSHOT_EPOCH: &str = "dev.hibou.fouine.snapshot_epoch";

/// Audited FIPS 180-4 SHA-256 (`sha2` crate, already in workspace lockfile via `ed25519-dalek`)
/// for standard OCI `@sha256:<64-hex>` transport digest verification (`ADR-014 §4.1`).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in sha256_bytes(data) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Stateless content-addressed rulepack blob cache (`${XDG_CACHE_HOME:-~/.cache}/fouine/rulepacks/`).
/// Holds immutable `<sha256>.rpack` blobs and tag-to-sha256 indexes — NEVER a sticky `active.ptr`!
#[derive(Clone, Debug)]
pub struct RulepackBlobCache {
    root: PathBuf,
}

impl RulepackBlobCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn default_user_cache() -> Self {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.trim().is_empty()
        {
            return Self::new(PathBuf::from(xdg).join("fouine/rulepacks"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Self::new(PathBuf::from(home).join(".cache/fouine/rulepacks"));
        }
        Self::new(std::env::temp_dir().join("fouine-rulepacks"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, sha256: &str) -> PathBuf {
        self.root
            .join("blobs")
            .join(format!("{}.rpack", sha256.to_ascii_lowercase()))
    }

    fn ref_index_path(&self, ref_key: &str) -> PathBuf {
        let safe = sha256_hex(ref_key.as_bytes());
        self.root.join("refs").join(format!("{safe}.sha256"))
    }

    pub fn put_blob(&self, bytes: &[u8]) -> Result<(PathBuf, String), CacheError> {
        if bytes.len() > MAX_RPACK_BYTES {
            return Err(CacheError::Http(format!(
                "rulepack exceeds {MAX_RPACK_BYTES} byte cap"
            )));
        }
        let digest = sha256_hex(bytes);
        let path = self.blob_path(&digest);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            fs::write(&path, bytes)?;
        }
        Ok((path, digest))
    }

    pub fn get_blob(&self, sha256: &str) -> Result<Vec<u8>, CacheError> {
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CacheError::PackDigestMismatch);
        }
        let path = self.blob_path(sha256);
        let bytes = read_rpack(&path)?;
        if sha256_hex(&bytes) != sha256.to_ascii_lowercase() {
            return Err(CacheError::PackDigestMismatch);
        }
        Ok(bytes)
    }

    pub fn record_ref_alias(&self, ref_key: &str, sha256: &str) -> Result<(), CacheError> {
        let path = self.ref_index_path(ref_key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, sha256.to_ascii_lowercase())?;
        Ok(())
    }

    pub fn resolve_ref_alias(&self, ref_key: &str) -> Option<String> {
        let path = self.ref_index_path(ref_key);
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "DetMap::is_empty")]
    pub annotations: DetMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciManifest {
    pub schema_version: u32,
    pub media_type: String,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(default, skip_serializing_if = "DetMap::is_empty")]
    pub annotations: DetMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageIndex {
    pub schema_version: u32,
    pub media_type: String,
    pub manifests: Vec<OciDescriptor>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredOciVersion {
    pub version: String,
    pub min_engine_version: String,
    pub format_version: u32,
    pub manifest_sha256: String,
    pub layer_sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PulledRpack {
    pub blob_path: PathBuf,
    pub rpack_bytes: Vec<u8>,
    pub manifest_sha256: String,
    pub layer_sha256: String,
    pub version: Option<String>,
    pub min_engine_version: Option<String>,
    pub format_version: Option<u32>,
}

#[derive(Clone, Debug)]
struct CachedBearerToken {
    origin: String,
    jwt: String,
    can_write: bool,
}

pub struct OciRulepackClient {
    username: Option<String>,
    secret_token: Option<String>,
    source_url: Option<String>,
    exchanged_bearer: Mutex<Option<CachedBearerToken>>,
    http: Agent,
}

fn resolve_default_source_url() -> Option<String> {
    if let Ok(explicit) = std::env::var("FOUINE_OCI_SOURCE") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let (Ok(server), Ok(repo)) = (
        std::env::var("GITHUB_SERVER_URL"),
        std::env::var("GITHUB_REPOSITORY"),
    ) {
        let server = server.trim().trim_end_matches('/');
        let repo = repo.trim().trim_start_matches('/');
        if !server.is_empty() && !repo.is_empty() {
            return Some(format!("{server}/{repo}"));
        }
    }
    None
}

fn upgrade_scope_for_write(scope: &str) -> String {
    scope
        .split_ascii_whitespace()
        .map(|entry| {
            if let Some(rest) = entry.strip_prefix("repository:")
                && let Some((repo, actions_raw)) = rest.rsplit_once(':')
            {
                let mut actions: Vec<&str> = actions_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .collect();
                if !actions.contains(&"pull") {
                    actions.push("pull");
                }
                if !actions.contains(&"push") {
                    actions.push("push");
                }
                return format!("repository:{repo}:{}", actions.join(","));
            }
            entry.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn registry_origin(url: &str) -> Result<String, CacheError> {
    let invalid = || CacheError::Http("invalid OCI endpoint".into());
    let uri = url.parse::<ureq::http::Uri>().map_err(|_| invalid())?;
    let scheme = uri.scheme_str().ok_or_else(invalid)?;
    let authority = uri.authority().ok_or_else(invalid)?.as_str();
    if !matches!(scheme, "http" | "https")
        || authority.contains(['@', '%'])
        || url.contains(['\\', '#'])
    {
        return Err(invalid());
    }
    Ok(format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

fn check_registry_destination(origin: &str, destination: &str) -> Result<(), CacheError> {
    if registry_origin(destination)? != origin {
        return Err(CacheError::Http(
            "refusing cross-origin OCI credential or upload destination".into(),
        ));
    }
    Ok(())
}

impl OciRulepackClient {
    pub fn new(secret_token: Option<String>) -> Self {
        let username = std::env::var("FOUINE_OCI_USER")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Self::with_credentials(username, secret_token)
    }

    pub fn with_credentials(username: Option<String>, secret_token: Option<String>) -> Self {
        let config = Agent::config_builder()
            .user_agent(format!("fouine/{}", fouine_core::ENGINE_VERSION))
            .http_status_as_error(false)
            .build();
        Self {
            username,
            secret_token,
            source_url: resolve_default_source_url(),
            exchanged_bearer: Mutex::new(None),
            http: Agent::new_with_config(config),
        }
    }

    pub fn with_source_url(mut self, source_url: Option<String>) -> Self {
        self.source_url = source_url.filter(|s| !s.trim().is_empty());
        self
    }

    fn current_auth_header(&self, origin: &str, need_write: bool) -> Option<String> {
        if let Ok(guard) = self.exchanged_bearer.lock()
            && let Some(ref cached) = *guard
            && cached.origin == origin
            && (!need_write || cached.can_write)
        {
            return Some(format!("Bearer {}", cached.jwt));
        }
        if self.username.is_none() {
            return self
                .secret_token
                .as_ref()
                .map(|tok| format!("Bearer {tok}"));
        }
        None
    }

    /// Performs standard OCI Distribution v2 `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`
    /// token exchange (required by GHCR `ghcr.io`, GitLab `registry.gitlab.com`, Codeberg, Forgejo, and Harbor).
    ///
    /// When `need_write` is set, any `repository:<repo>:<actions>` challenge scope is upgraded to
    /// include `push` (GHCR challenges even `POST /blobs/uploads/` with `:pull` only).
    fn exchange_bearer_token(
        &self,
        origin: &str,
        www_authenticate: &str,
        need_write: bool,
    ) -> Result<String, CacheError> {
        let rest = www_authenticate
            .trim()
            .strip_prefix("Bearer ")
            .or_else(|| www_authenticate.trim().strip_prefix("bearer "))
            .ok_or_else(|| {
                CacheError::Http(format!("unsupported auth challenge: {www_authenticate}"))
            })?;

        let params = parse_www_authenticate_params(rest);
        let realm = params
            .get("realm")
            .ok_or_else(|| CacheError::Http("OCI Bearer challenge missing realm".into()))?;
        check_registry_destination(origin, realm)?;
        let mut token_url = realm.clone();
        let mut sep = if token_url.contains('?') { '&' } else { '?' };
        if let Some(service) = params.get("service") {
            token_url.push(sep);
            token_url.push_str("service=");
            token_url.push_str(&pct_encode_query(service));
            sep = '&';
        }
        if let Some(scope) = params.get("scope") {
            let effective_scope = if need_write {
                upgrade_scope_for_write(scope)
            } else {
                scope.clone()
            };
            token_url.push(sep);
            token_url.push_str("scope=");
            token_url.push_str(&pct_encode_query(&effective_scope));
        }

        let mut req = self.http.get(&token_url).config().max_redirects(0).build();
        if let Some(ref tok) = self.secret_token {
            let user = self.username.as_deref().unwrap_or("token");
            let b64 = base64_encode(format!("{user}:{tok}").as_bytes());
            req = req.header("Authorization", &format!("Basic {b64}"));
        }
        let mut resp = req.call().map_err(|e| CacheError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(CacheError::Http(format!(
                "OCI token exchange at `{realm}` returned HTTP {status}"
            )));
        }
        let json: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| CacheError::Http(e.to_string()))?;
        let jwt = json
            .get("token")
            .or_else(|| json.get("access_token"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CacheError::Http("OCI token response missing `token` field".into()))?
            .to_string();

        if let Ok(mut guard) = self.exchanged_bearer.lock() {
            *guard = Some(CachedBearerToken {
                origin: origin.to_owned(),
                jwt: jwt.clone(),
                can_write: need_write,
            });
        }
        Ok(jwt)
    }

    fn oci_send(
        &self,
        method: &str,
        url: &str,
        need_write: bool,
        mut send_fn: impl FnMut(Option<&str>) -> Result<ureq::http::Response<ureq::Body>, CacheError>,
    ) -> Result<ureq::http::Response<ureq::Body>, CacheError> {
        let origin = registry_origin(url)?;
        for attempt in 0..2 {
            let auth = self.current_auth_header(&origin, need_write);
            let resp = send_fn(auth.as_deref())?;
            let status = resp.status().as_u16();
            let retry_auth = status == 401 || (need_write && status == 403);
            if retry_auth
                && attempt == 0
                && let Some(challenge) = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
            {
                self.exchange_bearer_token(&origin, challenge, need_write)?;
                continue;
            }
            if !(200..300).contains(&status) && !(method == "GET" && status == 404) {
                return Err(CacheError::Http(format!(
                    "{method} {url} returned HTTP {status}"
                )));
            }
            return Ok(resp);
        }
        Err(CacheError::Http(format!("{method} {url} unauthorized")))
    }

    fn oci_get(
        &self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>, CacheError> {
        let response = self.oci_get_or_missing(url, accept)?;
        if response.status().as_u16() == 404 {
            return Err(CacheError::Http(format!("GET {url} returned HTTP 404")));
        }
        Ok(response)
    }

    fn oci_get_or_missing(
        &self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>, CacheError> {
        self.oci_send("GET", url, false, |auth| {
            let mut req = self.http.get(url);
            if let Some(a) = accept {
                req = req.header("Accept", a);
            }
            if let Some(h) = auth {
                req = req.header("Authorization", h);
            }
            req.call().map_err(|e| CacheError::Http(e.to_string()))
        })
    }

    fn oci_post_empty(&self, url: &str) -> Result<ureq::http::Response<ureq::Body>, CacheError> {
        self.oci_send("POST", url, true, |auth| {
            let mut req = self.http.post(url).config().max_redirects(0).build();
            if let Some(h) = auth {
                req = req.header("Authorization", h);
            }
            req.send(&[][..])
                .map_err(|e| CacheError::Http(e.to_string()))
        })
    }

    fn oci_put(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, CacheError> {
        self.oci_send("PUT", url, true, |auth| {
            let mut req = self
                .http
                .put(url)
                .config()
                .max_redirects(0)
                .build()
                .header("Content-Type", content_type);
            if let Some(h) = auth {
                req = req.header("Authorization", h);
            }
            req.send(body).map_err(|e| CacheError::Http(e.to_string()))
        })
    }

    /// Discovers available SemVer rulepack versions on an OCI registry (`ADR-014 §4.1`):
    /// 1. Tries `GET /v2/<repo>/manifests/index` (works with pull-only tokens where `/tags/list` is disabled);
    /// 2. Falls back to standard OCI `GET /v2/<repo>/tags/list` + lightweight manifest fetches.
    pub fn list_versions(
        &self,
        base_url: &str,
        repository: &str,
    ) -> Result<Vec<DiscoveredOciVersion>, CacheError> {
        let base = base_url.trim_end_matches('/');

        // 1. Try `:index` OCI Image Index first.
        let index_url = format!("{base}/v2/{repository}/manifests/index");
        let accept = format!("{OCI_INDEX_MEDIA_TYPE}, application/json");
        if let Ok(mut resp) = self.oci_get(&index_url, Some(&accept))
            && let Ok(index) = resp.body_mut().read_json::<OciImageIndex>()
            && !index.manifests.is_empty()
        {
            let mut out = Vec::new();
            for desc in index.manifests {
                let version = desc
                    .annotations
                    .get(ANN_VERSION)
                    .cloned()
                    .unwrap_or_default();
                if version.is_empty() {
                    continue;
                }
                let min_engine = desc
                    .annotations
                    .get(ANN_MIN_ENGINE_VERSION)
                    .cloned()
                    .unwrap_or_else(|| "0.1.0".into());
                let format_version = desc
                    .annotations
                    .get(ANN_FORMAT_VERSION)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let manifest_sha256 = desc
                    .digest
                    .strip_prefix("sha256:")
                    .unwrap_or(&desc.digest)
                    .to_ascii_lowercase();
                out.push(DiscoveredOciVersion {
                    version,
                    min_engine_version: min_engine,
                    format_version,
                    manifest_sha256,
                    layer_sha256: None,
                });
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }

        // 2. Fallback: standard OCI `GET /v2/<repo>/tags/list`
        let tags_url = format!("{base}/v2/{repository}/tags/list?n=100");
        let mut resp = self.oci_get(&tags_url, None)?;
        let body: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| CacheError::Http(e.to_string()))?;
        let tags: Vec<String> = body
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .filter(|t| t != "index")
                    .collect()
            })
            .unwrap_or_default();

        let mut out = Vec::new();
        for tag in tags {
            if let Ok((manifest, manifest_sha)) = self.fetch_manifest(base, repository, &tag) {
                let version = manifest
                    .annotations
                    .get(ANN_VERSION)
                    .cloned()
                    .unwrap_or_else(|| tag.clone());
                let min_engine = manifest
                    .annotations
                    .get(ANN_MIN_ENGINE_VERSION)
                    .cloned()
                    .unwrap_or_else(|| "0.1.0".into());
                let format_version = manifest
                    .annotations
                    .get(ANN_FORMAT_VERSION)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let layer_sha = manifest
                    .layers
                    .iter()
                    .find(|l| l.media_type == FOUINE_RPACK_MEDIA_TYPE)
                    .and_then(|l| {
                        l.digest
                            .strip_prefix("sha256:")
                            .map(str::to_ascii_lowercase)
                    });
                out.push(DiscoveredOciVersion {
                    version,
                    min_engine_version: min_engine,
                    format_version,
                    manifest_sha256: manifest_sha,
                    layer_sha256: layer_sha,
                });
            }
        }
        Ok(out)
    }

    fn fetch_manifest(
        &self,
        base_url: &str,
        repository: &str,
        reference: &str,
    ) -> Result<(OciManifest, String), CacheError> {
        let url = format!("{base_url}/v2/{repository}/manifests/{reference}");
        let accept = format!("{OCI_MANIFEST_MEDIA_TYPE}, application/json");
        let mut resp = self.oci_get(&url, Some(&accept))?;
        let mut raw = Vec::new();
        resp.body_mut()
            .as_reader()
            .take((1024 * 1024) as u64)
            .read_to_end(&mut raw)?;
        let computed_sha = sha256_hex(&raw);
        let manifest: OciManifest = serde_json::from_slice(&raw)?;
        Ok((manifest, computed_sha))
    }

    /// Pulls a verified `.rpack` from an OCI v2 registry into `cache`, checking `@sha256:`
    /// integrity (against either manifest or layer digest) and optional Ed25519 signature.
    pub fn pull_rpack(
        &self,
        base_url: &str,
        repository: &str,
        tag_or_digest: &str,
        expected_sha256: Option<&str>,
        verifying_key: Option<&VerifyingKey>,
        cache: &RulepackBlobCache,
    ) -> Result<PulledRpack, CacheError> {
        self.pull_rpack_verified(
            base_url,
            repository,
            tag_or_digest,
            expected_sha256,
            verifying_key,
            cache,
            None,
        )
    }

    /// Enforce a separately authenticated runtime digest before downloading or caching.
    #[allow(clippy::too_many_arguments)]
    pub fn pull_rpack_verified(
        &self,
        base_url: &str,
        repository: &str,
        tag_or_digest: &str,
        expected_sha256: Option<&str>,
        verifying_key: Option<&VerifyingKey>,
        cache: &RulepackBlobCache,
        signed_runtime: Option<&str>,
    ) -> Result<PulledRpack, CacheError> {
        let base = base_url.trim_end_matches('/');
        let manifest_ref = match expected_sha256 {
            Some(sha) if tag_or_digest.is_empty() => format!("sha256:{sha}"),
            _ => tag_or_digest.to_string(),
        };
        let (manifest, manifest_sha) = self.fetch_manifest(base, repository, &manifest_ref)?;
        let layer = manifest
            .layers
            .iter()
            .find(|layer| layer.media_type == FOUINE_RPACK_MEDIA_TYPE)
            .ok_or_else(|| {
                CacheError::Http("missing FRPK v2 layer, rebuild and repin the pack".into())
            })?;
        if layer.size > MAX_RPACK_BYTES as u64
            || manifest
                .layers
                .iter()
                .filter(|layer| layer.media_type == FOUINE_RPACK_MEDIA_TYPE)
                .count()
                != 1
        {
            return Err(CacheError::Http(
                "oversized or ambiguous runtime layer".into(),
            ));
        }
        let layer_sha = layer
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| CacheError::Http("OCI layer digest missing sha256: prefix".into()))?
            .to_ascii_lowercase();

        if layer_sha.len() != 64 || !layer_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CacheError::PackDigestMismatch);
        }
        if let Some(exp) = expected_sha256 {
            let exp_lower = exp.to_ascii_lowercase();
            if manifest_sha != exp_lower && layer_sha != exp_lower {
                return Err(CacheError::PackDigestMismatch);
            }
        }

        if signed_runtime.is_some_and(|expected| {
            expected.len() != 64 || !expected.eq_ignore_ascii_case(&layer_sha)
        }) {
            return Err(CacheError::PackDigestMismatch);
        }
        let blob_url = format!("{base}/v2/{repository}/blobs/sha256:{layer_sha}");
        let mut resp = self.oci_get(&blob_url, None)?;
        let mut rpack_bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .take((MAX_RPACK_BYTES + 1) as u64)
            .read_to_end(&mut rpack_bytes)?;
        if rpack_bytes.len() > MAX_RPACK_BYTES {
            return Err(CacheError::Http(format!(
                "rulepack blob exceeded {MAX_RPACK_BYTES} byte cap"
            )));
        }
        if rpack_bytes.len() as u64 != layer.size || sha256_hex(&rpack_bytes) != layer_sha {
            return Err(CacheError::PackDigestMismatch);
        }

        if let Some(vk) = verifying_key {
            let sig_str = manifest
                .annotations
                .get(ANN_SIGNATURE)
                .map(String::as_str)
                .ok_or(CacheError::InvalidManifestSignature)?;
            verify_rpack_signature(&rpack_bytes, sig_str, vk)?;
        }

        let (blob_path, _) = cache.put_blob(&rpack_bytes)?;
        // Also alias the manifest sha256 so offline lookups by OCI manifest digest succeed in O(1)!
        let _ = cache.record_ref_alias(&format!("sha256:{manifest_sha}"), &layer_sha);
        if !tag_or_digest.is_empty() {
            let _ =
                cache.record_ref_alias(&format!("{base}/{repository}:{tag_or_digest}"), &layer_sha);
        }

        Ok(PulledRpack {
            blob_path,
            rpack_bytes,
            manifest_sha256: manifest_sha,
            layer_sha256: layer_sha,
            version: manifest.annotations.get(ANN_VERSION).cloned(),
            min_engine_version: manifest.annotations.get(ANN_MIN_ENGINE_VERSION).cloned(),
            format_version: manifest
                .annotations
                .get(ANN_FORMAT_VERSION)
                .and_then(|s| s.parse::<u32>().ok()),
        })
    }

    /// Pulls a runtime `.rpack` from an OCI v2 registry and enforces a full
    /// [`PublisherTrustPolicy`] over its [`SignedPackManifest`] annotations without ever
    /// downloading an attached `FOUINE_TESTS_MEDIA_TYPE` layer (`ADR-019`, Hibou `ADR-071`).
    #[allow(clippy::too_many_arguments)]
    pub fn pull_rpack_with_policy(
        &self,
        base_url: &str,
        repository: &str,
        tag_or_digest: &str,
        expected_sha256: Option<&str>,
        policy: &PublisherTrustPolicy,
        min_snapshot_epoch: Option<u64>,
        cache: &RulepackBlobCache,
    ) -> Result<PulledRpack, CacheError> {
        let base = base_url.trim_end_matches('/');
        let manifest_ref = match expected_sha256 {
            Some(sha) if tag_or_digest.is_empty() => format!("sha256:{sha}"),
            _ => tag_or_digest.to_string(),
        };
        let (manifest, manifest_sha) = self.fetch_manifest(base, repository, &manifest_ref)?;
        let layer = manifest
            .layers
            .iter()
            .find(|layer| layer.media_type == FOUINE_RPACK_MEDIA_TYPE)
            .ok_or_else(|| {
                CacheError::Http("missing FRPK v2 layer, rebuild and repin the pack".into())
            })?;
        if layer.size > MAX_RPACK_BYTES as u64
            || manifest
                .layers
                .iter()
                .filter(|layer| layer.media_type == FOUINE_RPACK_MEDIA_TYPE)
                .count()
                != 1
        {
            return Err(CacheError::Http(
                "oversized or ambiguous runtime layer".into(),
            ));
        }
        let layer_sha = layer
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| CacheError::Http("OCI layer digest missing sha256: prefix".into()))?
            .to_ascii_lowercase();
        if layer_sha.len() != 64 || !layer_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CacheError::PackDigestMismatch);
        }
        if let Some(exp) = expected_sha256 {
            let exp_lower = exp.to_ascii_lowercase();
            if manifest_sha != exp_lower && layer_sha != exp_lower {
                return Err(CacheError::PackDigestMismatch);
            }
        }

        let req_ann = |key: &str| -> Result<String, CacheError> {
            manifest
                .annotations
                .get(key)
                .cloned()
                .ok_or_else(|| CacheError::Http(format!("missing manifest annotation `{key}`")))
        };
        let signed = SignedPackManifest {
            version: req_ann(ANN_VERSION)?,
            format_version: req_ann(ANN_FORMAT_VERSION)?
                .parse::<u32>()
                .map_err(|_| CacheError::Http("invalid manifest format_version".into()))?,
            min_engine_version: req_ann(ANN_MIN_ENGINE_VERSION)?,
            runtime_sha256: layer_sha.clone(),
            tests_sha256: manifest.annotations.get(ANN_TESTS_SHA256).cloned(),
            publisher: req_ann(ANN_PUBLISHER)?,
            namespace: req_ann(ANN_NAMESPACE)?,
            registry: req_ann(ANN_REGISTRY)?,
            key_id: req_ann(ANN_KEY_ID)?,
            expires_at: manifest.annotations.get(ANN_EXPIRES_AT).cloned(),
            snapshot_epoch: req_ann(ANN_SNAPSHOT_EPOCH)?
                .parse::<u64>()
                .map_err(|_| CacheError::Http("invalid manifest snapshot_epoch".into()))?,
            signature: req_ann(ANN_MANIFEST_SIGNATURE)?,
        };

        let blob_url = format!("{base}/v2/{repository}/blobs/sha256:{layer_sha}");
        let mut resp = self.oci_get(&blob_url, None)?;
        let mut rpack_bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .take((MAX_RPACK_BYTES + 1) as u64)
            .read_to_end(&mut rpack_bytes)?;
        if rpack_bytes.len() > MAX_RPACK_BYTES {
            return Err(CacheError::Http(format!(
                "rulepack blob exceeded {MAX_RPACK_BYTES} byte cap"
            )));
        }
        if rpack_bytes.len() as u64 != layer.size || sha256_hex(&rpack_bytes) != layer_sha {
            return Err(CacheError::PackDigestMismatch);
        }

        verify_signed_pack_manifest(
            &signed,
            &rpack_bytes,
            None,
            false,
            policy,
            min_snapshot_epoch,
        )?;

        let (blob_path, _) = cache.put_blob(&rpack_bytes)?;
        let _ = cache.record_ref_alias(&format!("sha256:{manifest_sha}"), &layer_sha);
        if !tag_or_digest.is_empty() {
            let _ =
                cache.record_ref_alias(&format!("{base}/{repository}:{tag_or_digest}"), &layer_sha);
        }

        Ok(PulledRpack {
            blob_path,
            rpack_bytes,
            manifest_sha256: manifest_sha,
            layer_sha256: layer_sha,
            version: Some(signed.version),
            min_engine_version: Some(signed.min_engine_version),
            format_version: Some(signed.format_version),
        })
    }

    /// Pushes a compiled `.rpack` blob + annotated OCI manifest at `<repo>:<version>` AND
    /// updates `<repo>:index` OCI Image Index (`fouine rules push`, `ADR-014 §4.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn push_rpack(
        &self,
        base_url: &str,
        repository: &str,
        version: &str,
        min_engine_version: &str,
        format_version: u32,
        rpack_bytes: &[u8],
        signing_key: Option<&SigningKey>,
    ) -> Result<String, CacheError> {
        let base = base_url.trim_end_matches('/');

        let config_bytes = br#"{}"#;
        let config_sha = sha256_hex(config_bytes);
        self.upload_blob(base, repository, &config_sha, config_bytes)?;

        let layer_sha = sha256_hex(rpack_bytes);
        self.upload_blob(base, repository, &layer_sha, rpack_bytes)?;

        let mut annotations = DetMap::new();
        annotations.insert(ANN_VERSION.into(), version.to_string());
        annotations.insert(ANN_FORMAT_VERSION.into(), format_version.to_string());
        annotations.insert(
            ANN_MIN_ENGINE_VERSION.into(),
            min_engine_version.to_string(),
        );
        if let Some(ref src) = self.source_url
            && !src.trim().is_empty()
        {
            annotations.insert(ANN_SOURCE.into(), src.clone());
        }
        if let Some(sk) = signing_key {
            annotations.insert(ANN_SIGNATURE.into(), sign_rpack_bytes(rpack_bytes, sk));
        }

        let manifest = OciManifest {
            schema_version: 2,
            media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
            config: OciDescriptor {
                media_type: FOUINE_CONFIG_MEDIA_TYPE.into(),
                digest: format!("sha256:{config_sha}"),
                size: config_bytes.len() as u64,
                annotations: DetMap::new(),
            },
            layers: vec![OciDescriptor {
                media_type: FOUINE_RPACK_MEDIA_TYPE.into(),
                digest: format!("sha256:{layer_sha}"),
                size: rpack_bytes.len() as u64,
                annotations: DetMap::new(),
            }],
            annotations,
        };

        self.publish_manifest(base, repository, version, manifest)
    }

    /// Pushes a FRPK v2 runtime pack plus an optional isolated `FOUINE_TESTS_MEDIA_TYPE` layer
    /// bound together by a [`SignedPackManifest`] (`ADR-019`, Hibou `ADR-071`).
    pub fn push_signed_rpack(
        &self,
        base_url: &str,
        repository: &str,
        version: &str,
        manifest: &SignedPackManifest,
        runtime_bytes: &[u8],
        tests_bytes: Option<&[u8]>,
    ) -> Result<String, CacheError> {
        let base = base_url.trim_end_matches('/');
        let rt_sha = sha256_hex(runtime_bytes);
        let tests_sha = tests_bytes.map(sha256_hex);
        if rt_sha != manifest.runtime_sha256
            || tests_sha != manifest.tests_sha256
            || version != manifest.version
        {
            return Err(CacheError::PackDigestMismatch);
        }
        let cfg_bytes = serde_json::to_vec(manifest)?;
        let cfg_sha = sha256_hex(&cfg_bytes);
        self.upload_blob(base, repository, &cfg_sha, &cfg_bytes)?;
        self.upload_blob(base, repository, &rt_sha, runtime_bytes)?;
        if let (Some(bytes), Some(sha)) = (tests_bytes, tests_sha) {
            self.upload_blob(base, repository, &sha, bytes)?;
        }
        let tests_size = tests_bytes.map(|bytes| bytes.len() as u64);
        let oci_manifest = manifest.to_oci_manifest(runtime_bytes.len() as u64, tests_size);
        self.publish_manifest(base, repository, version, oci_manifest)
    }

    fn publish_manifest(
        &self,
        base: &str,
        repository: &str,
        version: &str,
        manifest: OciManifest,
    ) -> Result<String, CacheError> {
        // Only a missing index permits initialization. A transient failure or
        // corrupt response must never replace the entire release history.
        let index_url = format!("{base}/v2/{repository}/manifests/index");
        let mut response = self.oci_get_or_missing(&index_url, Some(OCI_INDEX_MEDIA_TYPE))?;
        let mut index = if response.status().as_u16() == 404 {
            OciImageIndex {
                schema_version: 2,
                media_type: OCI_INDEX_MEDIA_TYPE.into(),
                manifests: Vec::new(),
            }
        } else {
            let existing = response
                .body_mut()
                .read_json::<OciImageIndex>()
                .map_err(|e| CacheError::Http(format!("invalid registry index: {e}")))?;
            if existing.schema_version != 2 || existing.media_type != OCI_INDEX_MEDIA_TYPE {
                return Err(CacheError::Http("incompatible registry index".into()));
            }
            existing
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_sha = sha256_hex(&manifest_bytes);
        let manifest_url = format!("{base}/v2/{repository}/manifests/{version}");
        self.oci_put(&manifest_url, OCI_MANIFEST_MEDIA_TYPE, &manifest_bytes)?;

        index
            .manifests
            .retain(|m| m.annotations.get(ANN_VERSION).map(String::as_str) != Some(version));
        index.manifests.push(OciDescriptor {
            media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
            digest: format!("sha256:{manifest_sha}"),
            size: manifest_bytes.len() as u64,
            annotations: manifest.annotations,
        });
        let index_bytes = serde_json::to_vec(&index)?;
        self.oci_put(&index_url, OCI_INDEX_MEDIA_TYPE, &index_bytes)?;

        Ok(manifest_sha)
    }

    fn upload_blob(
        &self,
        base: &str,
        repository: &str,
        sha256: &str,
        bytes: &[u8],
    ) -> Result<(), CacheError> {
        let init_url = format!("{base}/v2/{repository}/blobs/uploads/");
        let init_resp = self.oci_post_empty(&init_url)?;
        let loc = init_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CacheError::Http("missing OCI upload location".into()))?;

        let sep = if loc.contains('?') { '&' } else { '?' };
        let upload_url = if loc.starts_with("http://") || loc.starts_with("https://") {
            format!("{loc}{sep}digest=sha256:{sha256}")
        } else {
            format!("{base}{loc}{sep}digest=sha256:{sha256}")
        };
        check_registry_destination(&registry_origin(base)?, &upload_url)?;
        let _ = self.oci_put(&upload_url, "application/octet-stream", bytes)?;
        Ok(())
    }
}

fn parse_www_authenticate_params(input: &str) -> DetMap<String, String> {
    let mut out = DetMap::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = input[k_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let v = input[v_start..i].to_string();
            if i < bytes.len() {
                i += 1;
            }
            v
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[v_start..i].trim().to_string()
        };
        if !key.is_empty() {
            out.insert(key, val);
        }
    }
    out
}

fn pct_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn sign_rpack_bytes(rpack_bytes: &[u8], signing_key: &SigningKey) -> String {
    let digest = sha256_bytes(rpack_bytes);
    let sig: Signature = signing_key.sign(&digest);
    let mut hex = String::with_capacity(128);
    for b in sig.to_bytes() {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("ed25519:{hex}")
}

pub fn verify_rpack_signature(
    rpack_bytes: &[u8],
    sig_str: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), CacheError> {
    let hex = sig_str
        .strip_prefix("ed25519:")
        .ok_or(CacheError::InvalidManifestSignature)?;
    if hex.len() != 128 {
        return Err(CacheError::InvalidManifestSignature);
    }
    let mut sig_bytes = [0u8; 64];
    for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0]).ok_or(CacheError::InvalidManifestSignature)?;
        let lo = hex_nibble(pair[1]).ok_or(CacheError::InvalidManifestSignature)?;
        sig_bytes[i] = (hi << 4) | lo;
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = sha256_bytes(rpack_bytes);
    verifying_key
        .verify(&digest, &sig)
        .map_err(|_| CacheError::InvalidManifestSignature)
}

pub fn parse_ed25519_public_key(raw: &str) -> Result<VerifyingKey, CacheError> {
    let hex = raw.trim().strip_prefix("ed25519:").unwrap_or(raw.trim());
    if hex.len() != 64 {
        return Err(CacheError::InvalidManifestSignature);
    }
    let mut bytes = [0u8; 32];
    for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0]).ok_or(CacheError::InvalidManifestSignature)?;
        let lo = hex_nibble(pair[1]).ok_or(CacheError::InvalidManifestSignature)?;
        bytes[i] = (hi << 4) | lo;
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| CacheError::InvalidManifestSignature)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn generate_ed25519_keypair(seed: [u8; 32]) -> (SigningKey, String) {
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let mut hex = String::with_capacity(64);
    for b in pub_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    (signing_key, format!("ed25519:{hex}"))
}

/// Signed manifest binding a runtime FRPK v2 artifact and an optional isolated
/// verification-fixture bundle to the same publisher identity and signature (`ADR-019`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPackManifest {
    pub version: String,
    pub format_version: u32,
    pub min_engine_version: String,
    pub runtime_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_sha256: Option<String>,
    pub publisher: String,
    pub namespace: String,
    pub registry: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub snapshot_epoch: u64,
    pub signature: String,
}

impl SignedPackManifest {
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::from(&b"fouine.signed-pack-manifest.v2\0"[..]);
        let push_field = |buf: &mut Vec<u8>, val: &str| {
            let bytes = val.as_bytes();
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(bytes);
        };
        push_field(&mut buf, &self.version);
        buf.extend_from_slice(&self.format_version.to_be_bytes());
        push_field(&mut buf, &self.min_engine_version);
        push_field(&mut buf, &self.runtime_sha256);
        push_field(&mut buf, self.tests_sha256.as_deref().unwrap_or(""));
        push_field(&mut buf, &self.publisher);
        push_field(&mut buf, &self.namespace);
        push_field(&mut buf, &self.registry);
        push_field(&mut buf, &self.key_id);
        push_field(&mut buf, self.expires_at.as_deref().unwrap_or(""));
        buf.extend_from_slice(&self.snapshot_epoch.to_be_bytes());
        buf
    }

    pub fn to_oci_manifest(&self, runtime_size: u64, tests_size: Option<u64>) -> OciManifest {
        let mut layers = vec![OciDescriptor {
            media_type: FOUINE_RPACK_MEDIA_TYPE.into(),
            digest: format!("sha256:{}", self.runtime_sha256),
            size: runtime_size,
            annotations: DetMap::new(),
        }];
        if let (Some(tsha), Some(tsize)) = (&self.tests_sha256, tests_size) {
            layers.push(OciDescriptor {
                media_type: FOUINE_TESTS_MEDIA_TYPE.into(),
                digest: format!("sha256:{tsha}"),
                size: tsize,
                annotations: DetMap::new(),
            });
        }
        let mut annotations = DetMap::new();
        annotations.insert(ANN_VERSION.into(), self.version.clone());
        annotations.insert(ANN_FORMAT_VERSION.into(), self.format_version.to_string());
        annotations.insert(
            ANN_MIN_ENGINE_VERSION.into(),
            self.min_engine_version.clone(),
        );
        annotations.insert(ANN_PUBLISHER.into(), self.publisher.clone());
        annotations.insert(ANN_NAMESPACE.into(), self.namespace.clone());
        annotations.insert(ANN_REGISTRY.into(), self.registry.clone());
        annotations.insert(ANN_KEY_ID.into(), self.key_id.clone());
        annotations.insert(ANN_SNAPSHOT_EPOCH.into(), self.snapshot_epoch.to_string());
        annotations.insert(ANN_MANIFEST_SIGNATURE.into(), self.signature.clone());
        if let Some(ref exp) = self.expires_at {
            annotations.insert(ANN_EXPIRES_AT.into(), exp.clone());
        }
        if let Some(ref tsha) = self.tests_sha256 {
            annotations.insert(ANN_TESTS_SHA256.into(), tsha.clone());
        }
        let cfg_bytes = serde_json::to_vec(self).unwrap_or_default();
        OciManifest {
            schema_version: 2,
            media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
            config: OciDescriptor {
                media_type: FOUINE_CONFIG_MEDIA_TYPE.into(),
                digest: format!("sha256:{}", sha256_hex(&cfg_bytes)),
                size: cfg_bytes.len() as u64,
                annotations: DetMap::new(),
            },
            layers,
            annotations,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_signed_pack_manifest(
    version: &str,
    format_version: u32,
    min_engine_version: &str,
    runtime_bytes: &[u8],
    tests_bytes: Option<&[u8]>,
    publisher: &str,
    namespace: &str,
    registry: &str,
    key_id: &str,
    expires_at: Option<&str>,
    snapshot_epoch: u64,
    signing_key: &SigningKey,
) -> SignedPackManifest {
    let mut manifest = SignedPackManifest {
        version: version.into(),
        format_version,
        min_engine_version: min_engine_version.into(),
        runtime_sha256: sha256_hex(runtime_bytes),
        tests_sha256: tests_bytes.map(sha256_hex),
        publisher: publisher.into(),
        namespace: namespace.into(),
        registry: registry.into(),
        key_id: key_id.into(),
        expires_at: expires_at.map(String::from),
        snapshot_epoch,
        signature: String::new(),
    };
    let payload = manifest.canonical_signing_payload();
    manifest.signature = sign_rpack_bytes(&payload, signing_key);
    manifest
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustedSigningKey {
    pub key_id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherTrustPolicy {
    pub allowed_registries: fouine_core::DetSet<String>,
    pub publisher_keys: DetMap<String, Vec<TrustedSigningKey>>,
    pub namespace_owners: DetMap<String, String>,
    pub revoked_key_ids: fouine_core::DetSet<String>,
    pub reference_date: String,
}

/// Verifies registry allowlist, namespace ownership, anti-replay snapshot epoch,
/// expiry, key revocation/rotation, Ed25519 signature, runtime digest, and optional
/// isolated test artifact binding (`ADR-014`, `ADR-019`, Hibou `ADR-071`).
pub fn verify_signed_pack_manifest(
    manifest: &SignedPackManifest,
    runtime_bytes: &[u8],
    tests_bytes: Option<&[u8]>,
    require_tests: bool,
    policy: &PublisherTrustPolicy,
    min_snapshot_epoch: Option<u64>,
) -> Result<(), CacheError> {
    if !policy.allowed_registries.contains(&manifest.registry) {
        return Err(CacheError::Http(format!(
            "untrusted registry `{}`",
            manifest.registry
        )));
    }
    if policy.namespace_owners.get(&manifest.namespace) != Some(&manifest.publisher) {
        return Err(CacheError::Http(format!(
            "publisher `{}` is not authorized for namespace `{}`",
            manifest.publisher, manifest.namespace
        )));
    }
    if let Some(min_ep) = min_snapshot_epoch
        && manifest.snapshot_epoch < min_ep
    {
        return Err(CacheError::Http(format!(
            "snapshot replay rejected: epoch {} < minimum {min_ep}",
            manifest.snapshot_epoch
        )));
    }
    if let Some(ref exp) = manifest.expires_at
        && exp.as_str() < policy.reference_date.as_str()
    {
        return Err(CacheError::Http(format!(
            "manifest expired on {exp} (reference date {})",
            policy.reference_date
        )));
    }
    if policy.revoked_key_ids.contains(&manifest.key_id) {
        return Err(CacheError::Http(format!(
            "signing key `{}` is revoked",
            manifest.key_id
        )));
    }
    let key = policy
        .publisher_keys
        .get(&manifest.publisher)
        .and_then(|keys| keys.iter().find(|k| k.key_id == manifest.key_id))
        .ok_or_else(|| {
            CacheError::Http(format!(
                "unknown signing key `{}` for publisher `{}`",
                manifest.key_id, manifest.publisher
            ))
        })?;
    if key.revoked {
        return Err(CacheError::Http(format!(
            "signing key `{}` is revoked",
            key.key_id
        )));
    }
    if let Some(ref not_after) = key.not_after
        && not_after.as_str() < policy.reference_date.as_str()
    {
        return Err(CacheError::Http(format!(
            "signing key `{}` expired on {not_after} (reference date {})",
            key.key_id, policy.reference_date
        )));
    }
    let verifying_key = parse_ed25519_public_key(&key.public_key)?;
    let payload = manifest.canonical_signing_payload();
    verify_rpack_signature(&payload, &manifest.signature, &verifying_key)?;
    if sha256_hex(runtime_bytes) != manifest.runtime_sha256 {
        return Err(CacheError::PackDigestMismatch);
    }
    if require_tests && (manifest.tests_sha256.is_none() || tests_bytes.is_none()) {
        return Err(CacheError::Http(
            "verification requires bound test artifact".into(),
        ));
    }
    if let Some(tb) = tests_bytes {
        let actual = sha256_hex(tb);
        if manifest.tests_sha256.as_deref() != Some(actual.as_str()) {
            return Err(CacheError::PackDigestMismatch);
        }
    }
    Ok(())
}

/// Strictly offline import of a signed rulepack bundle into `RulepackBlobCache`.
/// Stores ONLY the runtime `.rpack` bytes; isolated test fixtures are never placed
/// into the runtime blob cache.
pub fn import_offline_rpack_bundle(
    cache: &RulepackBlobCache,
    manifest: &SignedPackManifest,
    runtime_bytes: &[u8],
    tests_bytes: Option<&[u8]>,
    require_tests: bool,
    policy: &PublisherTrustPolicy,
    min_snapshot_epoch: Option<u64>,
) -> Result<PathBuf, CacheError> {
    verify_signed_pack_manifest(
        manifest,
        runtime_bytes,
        tests_bytes,
        require_tests,
        policy,
        min_snapshot_epoch,
    )?;
    let (blob_path, sha) = cache.put_blob(runtime_bytes)?;
    let alias = format!(
        "{}/{}:{}",
        manifest.registry, manifest.namespace, manifest.version
    );
    cache.record_ref_alias(&alias, &sha)?;
    Ok(blob_path)
}

/// Metadata-only entry in a signed, compressed rulepack catalog snapshot (`ADR-071 §1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogPackEntry {
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub oci_ref: String,
    pub manifest_sha256: String,
    pub min_engine_version: String,
    pub license: String,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub concerns: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rule_count: usize,
}

const MAX_CATALOG_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Signed, zstd-compressed metadata-only catalog snapshot enabling offline `fouine rules search`
/// with zero recurring backend cost (`ADR-071 §1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulepackCatalogSnapshot {
    pub snapshot_epoch: u64,
    pub published_at: String,
    pub expires_at: String,
    pub key_id: String,
    pub entries: Vec<CatalogPackEntry>,
    pub signature: String,
}

impl RulepackCatalogSnapshot {
    pub fn canonical_signing_payload(&self) -> Vec<u8> {
        let mut copy = self.clone();
        copy.signature.clear();
        let mut buf = Vec::from(&b"fouine.catalog-snapshot.v1\0"[..]);
        if let Ok(json) = serde_json::to_vec(&copy) {
            buf.extend_from_slice(&json);
        }
        buf
    }

    pub fn sign(&mut self, signing_key: &SigningKey) {
        let payload = self.canonical_signing_payload();
        self.signature = sign_rpack_bytes(&payload, signing_key);
    }

    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        reference_date: &str,
        min_epoch: Option<u64>,
    ) -> Result<(), CacheError> {
        if let Some(min_ep) = min_epoch
            && self.snapshot_epoch < min_ep
        {
            return Err(CacheError::Http(format!(
                "catalog snapshot replay rejected: epoch {} < minimum {min_ep}",
                self.snapshot_epoch
            )));
        }
        if !self.expires_at.is_empty() && self.expires_at.as_str() < reference_date {
            return Err(CacheError::Http(format!(
                "catalog snapshot expired on {} (reference date {reference_date})",
                self.expires_at
            )));
        }
        let payload = self.canonical_signing_payload();
        verify_rpack_signature(&payload, &self.signature, verifying_key)
    }

    pub fn to_zst_bytes(&self) -> Result<Vec<u8>, CacheError> {
        let json = serde_json::to_vec(self)?;
        zstd::encode_all(json.as_slice(), 3).map_err(|e| CacheError::Http(e.to_string()))
    }

    pub fn from_zst_bytes(bytes: &[u8]) -> Result<Self, CacheError> {
        let mut decoder = zstd::Decoder::new(bytes).map_err(|e| CacheError::Http(e.to_string()))?;
        let mut out = Vec::new();
        decoder
            .by_ref()
            .take((MAX_CATALOG_JSON_BYTES + 1) as u64)
            .read_to_end(&mut out)?;
        if out.len() > MAX_CATALOG_JSON_BYTES {
            return Err(CacheError::Http(
                "catalog snapshot exceeded size cap".into(),
            ));
        }
        Ok(serde_json::from_slice(&out)?)
    }

    /// Case-insensitive offline search over catalog entries.
    pub fn search(
        &self,
        query: &str,
        language: Option<&str>,
        concern: Option<&str>,
    ) -> Vec<&CatalogPackEntry> {
        let q = query.trim().to_ascii_lowercase();
        let lang = language.map(str::to_ascii_lowercase);
        let con = concern.map(str::to_ascii_lowercase);
        self.entries
            .iter()
            .filter(|e| {
                if !q.is_empty() {
                    let hay = format!("{}/{} {} {}", e.namespace, e.name, e.description, e.oci_ref)
                        .to_ascii_lowercase();
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                if let Some(ref l) = lang
                    && !e.languages.iter().any(|x| x.eq_ignore_ascii_case(l))
                {
                    return false;
                }
                if let Some(ref c) = con
                    && !e.concerns.iter().any(|x| x.eq_ignore_ascii_case(c))
                {
                    return false;
                }
                true
            })
            .collect()
    }

    /// Quota-exhaustion / offline fallback selector: verifies `candidate` when present and valid,
    /// otherwise falls back to `last_trusted` while still enforcing policy/signature/expiry.
    pub fn select_trusted_snapshot(
        candidate: Option<&[u8]>,
        last_trusted: Option<&[u8]>,
        verifying_key: &VerifyingKey,
        reference_date: &str,
        min_epoch: Option<u64>,
    ) -> Result<Self, CacheError> {
        if let Some(raw) = candidate
            && let Ok(snap) = Self::from_zst_bytes(raw)
            && snap
                .verify(verifying_key, reference_date, min_epoch)
                .is_ok()
        {
            return Ok(snap);
        }
        let fallback = last_trusted.ok_or_else(|| {
            CacheError::Http("no valid trusted catalog snapshot available".into())
        })?;
        let snap = Self::from_zst_bytes(fallback)?;
        snap.verify(verifying_key, reference_date, min_epoch)?;
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
    };

    use super::*;

    #[test]
    fn registry_destinations_require_matching_scheme_host_and_port() {
        let origin = "https://registry.example";
        assert!(check_registry_destination(origin, "https://REGISTRY.example/token?x=1").is_ok());
        for url in [
            "http://registry.example/token",
            "https://registry.example:9000/",
            "https://registry.example.other/",
            "https://user@registry.example/",
            "//other.example/",
        ] {
            assert!(check_registry_destination(origin, url).is_err());
        }
    }

    #[test]
    fn failed_index_reads_stop_publication() {
        for status in ["500 Internal Server Error", "200 OK"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0; 1024];
                let len = stream.read(&mut buf).unwrap();
                assert!(buf[..len].starts_with(b"GET /v2/acme/rules/manifests/index "));
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
                )
                .unwrap();
            });
            let desc = OciDescriptor {
                media_type: FOUINE_CONFIG_MEDIA_TYPE.into(),
                digest: String::new(),
                size: 0,
                annotations: DetMap::new(),
            };
            let manifest = OciManifest {
                schema_version: 2,
                media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
                config: desc,
                layers: Vec::new(),
                annotations: DetMap::new(),
            };
            let err = OciRulepackClient::new(None)
                .publish_manifest(&base, "acme/rules", "1.0.0", manifest)
                .unwrap_err();
            assert!(err.to_string().contains("index"), "{err}");
            server.join().unwrap();
        }
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn oci_push_list_and_signed_pull_roundtrip_over_mock_registry() {
        let blobs: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
        let manifests: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let b_srv = Arc::clone(&blobs);
        let m_srv = Arc::clone(&manifests);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = header_end
                        && req_buf.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let Some(hend) = header_end else { continue };
                let hdr_str = String::from_utf8_lossy(&req_buf[..hend - 4]).to_string();
                let body = req_buf[hend..hend + content_len].to_vec();
                let mut first = hdr_str.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let target = first.next().unwrap_or("");

                if method == "POST" && target.contains("/blobs/uploads/") {
                    let resp = "HTTP/1.1 202 Accepted\r\nConnection: close\r\nLocation: /v2/acme/rules/blobs/uploads/1\r\nContent-Length: 0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "PUT" && target.contains("/blobs/uploads/") {
                    if let Some(dig) = target.split("digest=sha256:").nth(1) {
                        b_srv.lock().unwrap().insert(dig.to_string(), body);
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                } else if method == "PUT" && target.contains("/manifests/") {
                    let tag = target.rsplit('/').next().unwrap_or("").to_string();
                    let sha = sha256_hex(&body);
                    let mut guard = m_srv.lock().unwrap();
                    guard.insert(tag, body.clone());
                    guard.insert(format!("sha256:{sha}"), body);
                    let _ = stream.write_all(
                        b"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                } else if method == "GET" && target.contains("/manifests/") {
                    let tag = target.rsplit('/').next().unwrap_or("");
                    if let Some(data) = m_srv.lock().unwrap().get(tag).cloned() {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&data);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    }
                } else if method == "GET" && target.contains("/blobs/sha256:") {
                    let dig = target.rsplit("sha256:").next().unwrap_or("");
                    if let Some(data) = b_srv.lock().unwrap().get(dig).cloned() {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&data);
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            }
        });

        let client = OciRulepackClient::new(None);
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let base = format!("http://{addr}");
        let payload = b"FRPK\x00\x00\x00\x02mock-rpack-bytes";

        let m_sha = client
            .push_rpack(&base, "acme/rules", "1.2.3", "0.1.0", 2, payload, Some(&sk))
            .unwrap();
        let versions = client.list_versions(&base, "acme/rules").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.2.3");
        assert_eq!(versions[0].manifest_sha256, m_sha);

        let cache_dir =
            std::env::temp_dir().join(format!("fouine-oci-test-{}", std::process::id()));
        let cache = RulepackBlobCache::new(&cache_dir);
        assert!(matches!(
            client.pull_rpack_verified(
                &base,
                "acme/rules",
                "1.2.3",
                Some(&m_sha),
                Some(&vk),
                &cache,
                Some(&"0".repeat(64))
            ),
            Err(CacheError::PackDigestMismatch)
        ));
        let pulled = client
            .pull_rpack(
                &base,
                "acme/rules",
                "1.2.3",
                Some(&m_sha),
                Some(&vk),
                &cache,
            )
            .unwrap();
        assert_eq!(pulled.rpack_bytes, payload);
        assert_eq!(pulled.version.as_deref(), Some("1.2.3"));
        let _ = fs::remove_dir_all(&cache_dir);
    }

    #[test]
    fn oci_www_authenticate_bearer_exchange_matches_ghcr_gitlab_codeberg() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let realm = format!("{base}/token");

        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let req_lower = req.to_ascii_lowercase();
                let first = req.lines().next().unwrap_or("");
                if first.starts_with("GET /token?") {
                    let jwt = if req_lower.contains("authorization: basic ") {
                        "authed-jwt-xyz"
                    } else {
                        "anon-jwt-abc"
                    };
                    let body = format!(r#"{{"token":"{jwt}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first.starts_with("GET /v2/hibouhq/fouine-rules/manifests/index") {
                    if !req_lower.contains("authorization: bearer authed-jwt-xyz")
                        && !req_lower.contains("authorization: bearer anon-jwt-abc")
                    {
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"ghcr.io\",scope=\"repository:hibouhq/fouine-rules:pull\"\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let body = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":42,"annotations":{"org.opencontainers.image.version":"1.2.3","dev.hibou.fouine.min_engine_version":"0.1.0","dev.hibou.fouine.rpack.format_version":"2"}}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            }
        });

        let authed = OciRulepackClient::with_credentials(
            Some("ggjulio".into()),
            Some("ghs_mock_token".into()),
        );
        let versions = authed.list_versions(&base, "hibouhq/fouine-rules").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.2.3");

        let anon = OciRulepackClient::with_credentials(None, None);
        let versions = anon.list_versions(&base, "hibouhq/fouine-rules").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.2.3");
    }

    #[test]
    fn upgrade_scope_for_write_appends_push_to_pull_only_challenges() {
        assert_eq!(
            upgrade_scope_for_write("repository:hibouhq/fouine-rules:pull"),
            "repository:hibouhq/fouine-rules:pull,push"
        );
        assert_eq!(
            upgrade_scope_for_write("repository:hibouhq/fouine-rules:pull,push"),
            "repository:hibouhq/fouine-rules:pull,push"
        );
        assert_eq!(
            upgrade_scope_for_write("repository:a/b:push repository:c/d:pull registry:catalog:*"),
            "repository:a/b:push,pull repository:c/d:pull,push registry:catalog:*"
        );
    }

    #[test]
    fn oci_push_upgrades_pull_only_ghcr_challenge_and_sets_source_annotation() {
        let manifests: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let realm = format!("{base}/token");

        let m_srv = Arc::clone(&manifests);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = header_end
                        && req_buf.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let Some(hend) = header_end else { continue };
                let hdr_str = String::from_utf8_lossy(&req_buf[..hend - 4]).to_string();
                let hdr_lower = hdr_str.to_ascii_lowercase();
                let body = req_buf[hend..hend + content_len].to_vec();
                let mut first = hdr_str.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let target = first.next().unwrap_or("");

                if method == "GET" && target.starts_with("/token?") {
                    if !hdr_lower.contains("authorization: basic ") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else {
                        let jwt = if target.contains("pull%2Cpush")
                            || target.contains("pull,push")
                            || target.contains("push%2Cpull")
                            || target.contains("push,pull")
                        {
                            "ghcr-write-jwt"
                        } else {
                            "ghcr-pull-only-jwt"
                        };
                        let resp_body = format!(r#"{{"token":"{jwt}"}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else if method == "GET"
                    && target.starts_with("/v2/hibouhq/fouine-rules/manifests/index")
                {
                    if !hdr_lower.contains("authorization: bearer ghcr-pull-only-jwt")
                        && !hdr_lower.contains("authorization: bearer ghcr-write-jwt")
                    {
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"ghcr.io\",scope=\"repository:hibouhq/fouine-rules:pull\"\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if let Some(data) = m_srv.lock().unwrap().get("index").cloned() {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&data);
                    } else {
                        let resp_body = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":10,"annotations":{"org.opencontainers.image.version":"0.0.1","dev.hibou.fouine.min_engine_version":"0.1.0","dev.hibou.fouine.rpack.format_version":"2"}}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else if method == "POST" || method == "PUT" {
                    if hdr_lower.contains("authorization: bearer ghcr-pull-only-jwt") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else if !hdr_lower.contains("authorization: bearer ghcr-write-jwt") {
                        // Mirror GHCR's exact behavior: return :pull scope even on POST/PUT challenges.
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"{realm}\",service=\"ghcr.io\",scope=\"repository:hibouhq/fouine-rules:pull\"\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if method == "POST" && target.contains("/blobs/uploads/") {
                        let resp = "HTTP/1.1 202 Accepted\r\nConnection: close\r\nLocation: /v2/hibouhq/fouine-rules/blobs/uploads/1\r\nContent-Length: 0\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                    } else if method == "PUT" && target.contains("/blobs/uploads/") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else if method == "PUT" && target.contains("/manifests/") {
                        let tag = target.rsplit('/').next().unwrap_or("").to_string();
                        m_srv.lock().unwrap().insert(tag, body);
                        let _ = stream.write_all(
                            b"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            }
        });

        let client = OciRulepackClient::with_credentials(
            Some("ggjulio".into()),
            Some("ghs_mock_token".into()),
        )
        .with_source_url(Some("https://github.com/hibouhq/fouine".into()));

        // Seed the cached token as read-only first, then verify push_rpack upgrades to :pull,push.
        let initial = client.list_versions(&base, "hibouhq/fouine-rules").unwrap();
        assert_eq!(initial.len(), 1);

        let payload = b"FRPK\x00\x00\x00\x02ghcr-push-test";
        let m_sha = client
            .push_rpack(
                &base,
                "hibouhq/fouine-rules",
                "0.1.0",
                "0.1.0",
                2,
                payload,
                None,
            )
            .unwrap();
        assert_eq!(m_sha.len(), 64);

        let guard = manifests.lock().unwrap();
        let manifest_json = String::from_utf8(guard.get("0.1.0").unwrap().clone()).unwrap();
        assert!(
            manifest_json.contains(
                r#""org.opencontainers.image.source":"https://github.com/hibouhq/fouine""#
            ),
            "expected ANN_SOURCE in pushed manifest: {manifest_json}"
        );
    }
}

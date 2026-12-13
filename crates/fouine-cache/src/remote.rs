#![forbid(unsafe_code)]

//! Live HTTPS streaming remote CAS client (`hibou://` & `https://` Artifactory/OCI)
//! plus real Ed25519 manifest signing & verification (`ADR-006 §1–§2`).
//!
//! Zero OpenSSL (`rustls-tls` only) and zero presigned S3 URLs.

use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ureq::Agent;

use fouine_core::ContentDigest;

use crate::{
    CacheError, CacheManifest, Fpack, MAX_PACK_BYTES, PackError, RemoteAccess, RemoteEndpoint,
    pack_digest,
};

/// Signs a `CacheManifest`'s canonical `manifest_digest()` with Ed25519 (`ADR-006 §1`).
pub fn sign_manifest(manifest: &mut CacheManifest, signing_key: &SigningKey) {
    let digest = manifest.manifest_digest();
    let sig: Signature = signing_key.sign(digest.as_bytes());
    let hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    manifest.signature = Some(format!("ed25519:{hex}"));
}

/// Cryptographically verifies a `CacheManifest`'s Ed25519 signature against a pinned public key.
pub fn verify_manifest(
    manifest: &CacheManifest,
    verifying_key: &VerifyingKey,
) -> Result<(), CacheError> {
    let sig_str = manifest
        .signature
        .as_deref()
        .ok_or(CacheError::InvalidManifestSignature)?;
    let hex = sig_str
        .strip_prefix("ed25519:")
        .ok_or(CacheError::InvalidManifestSignature)?;
    if hex.len() != 128 {
        return Err(CacheError::InvalidManifestSignature);
    }
    let mut bytes = [0u8; 64];
    for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0]).ok_or(CacheError::InvalidManifestSignature)?;
        let lo = hex_nibble(pair[1]).ok_or(CacheError::InvalidManifestSignature)?;
        bytes[i] = (hi << 4) | lo;
    }
    let sig = Signature::from_bytes(&bytes);
    let digest = manifest.manifest_digest();
    verifying_key
        .verify(digest.as_bytes(), &sig)
        .map_err(|_| CacheError::InvalidManifestSignature)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Streaming HTTPS client for `hibou://` (Option A) and `https://` Artifactory/OCI (Option B).
pub struct RemoteCasClient {
    endpoint: RemoteEndpoint,
    access: RemoteAccess,
    bearer_token: Option<String>,
    http: Agent,
}

impl RemoteCasClient {
    pub fn new(
        endpoint: RemoteEndpoint,
        access: RemoteAccess,
        bearer_token: Option<String>,
    ) -> Result<Self, CacheError> {
        let config = Agent::config_builder()
            .user_agent(format!("fouine/{}", fouine_core::ENGINE_VERSION))
            .build();
        let http = Agent::new_with_config(config);
        Ok(Self {
            endpoint,
            access,
            bearer_token,
            http,
        })
    }

    pub fn access(&self) -> RemoteAccess {
        self.access
    }

    /// Streams a packfile from remote CAS with a hard 32 MiB cap, verifies its outer
    /// `BLAKE3` digest AND inner `FPK1` integrity before returning.
    pub fn get_pack(
        &self,
        org: &str,
        repo: &str,
        digest: ContentDigest,
    ) -> Result<Vec<u8>, CacheError> {
        let url = self.endpoint.pack_url(org, repo, digest)?;
        let mut req = self.http.get(&url);
        if let Some(ref tok) = self.bearer_token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut resp = req.call().map_err(|e| CacheError::Http(e.to_string()))?;

        let mut bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .take((MAX_PACK_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_PACK_BYTES {
            return Err(CacheError::Pack(PackError::PackTooLarge));
        }
        if pack_digest(&bytes) != digest {
            return Err(CacheError::PackDigestMismatch);
        }
        Fpack::decode(&bytes)?;
        Ok(bytes)
    }

    /// Uploads a verified `.fpack` to remote CAS (strictly refused under `RemoteAccess::ReadOnly`).
    pub fn put_pack(
        &self,
        org: &str,
        repo: &str,
        pack: &[u8],
    ) -> Result<ContentDigest, CacheError> {
        if self.access == RemoteAccess::ReadOnly {
            return Err(CacheError::ReadOnlyRemote);
        }
        Fpack::decode(pack)?;
        let digest = pack_digest(pack);
        let url = self.endpoint.pack_url(org, repo, digest)?;
        let mut req = self
            .http
            .put(&url)
            .header("Content-Type", "application/octet-stream");
        if let Some(ref tok) = self.bearer_token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let _ = req
            .send(pack)
            .map_err(|e| CacheError::Http(e.to_string()))?;
        Ok(digest)
    }

    /// Downloads and optionally Ed25519-verifies a `CacheManifest` for `ref_or_sha`.
    pub fn get_manifest(
        &self,
        org: &str,
        repo: &str,
        ref_or_sha: &str,
        verifying_key: Option<&VerifyingKey>,
    ) -> Result<CacheManifest, CacheError> {
        let url = self.manifest_url(org, repo, ref_or_sha)?;
        let mut req = self.http.get(&url);
        if let Some(ref tok) = self.bearer_token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut resp = req.call().map_err(|e| CacheError::Http(e.to_string()))?;
        let manifest: CacheManifest = resp
            .body_mut()
            .read_json()
            .map_err(|e| CacheError::Http(e.to_string()))?;
        if let Some(vk) = verifying_key {
            verify_manifest(&manifest, vk)?;
        }
        Ok(manifest)
    }

    /// Uploads a `CacheManifest` to remote CAS (strictly refused under `RemoteAccess::ReadOnly`).
    pub fn put_manifest(
        &self,
        org: &str,
        repo: &str,
        sha: &str,
        manifest: &CacheManifest,
    ) -> Result<(), CacheError> {
        if self.access == RemoteAccess::ReadOnly {
            return Err(CacheError::ReadOnlyRemote);
        }
        let url = self.manifest_url(org, repo, sha)?;
        let mut req = self.http.put(&url);
        if let Some(ref tok) = self.bearer_token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let _ = req
            .send_json(manifest)
            .map_err(|e| CacheError::Http(e.to_string()))?;
        Ok(())
    }

    /// Checks which pack digests are missing on the remote CAS (`POST .../packs/missing`
    /// for `hibou://`, `HEAD` probe for Artifactory/OCI; `ADR-006 §2`).
    pub fn missing_packs(
        &self,
        org: &str,
        repo: &str,
        digests: &[ContentDigest],
    ) -> Result<Vec<ContentDigest>, CacheError> {
        crate::validate_slug_segment("org", org)?;
        crate::validate_slug_segment("repo", repo)?;
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        match &self.endpoint {
            RemoteEndpoint::HibouProxy { base_url } => {
                let url = format!(
                    "{base_url}/api/v1/orgs/github/{org}/repos/{repo}/fouine-cache/packs/missing"
                );
                let hexes: Vec<String> = digests.iter().map(|d| d.to_hex()).collect();
                let mut req = self.http.post(&url);
                if let Some(ref tok) = self.bearer_token {
                    req = req.header("Authorization", &format!("Bearer {tok}"));
                }
                if let Ok(mut resp) = req.send_json(&hexes)
                    && let Ok(missing_hex) = resp.body_mut().read_json::<Vec<String>>()
                {
                    return Ok(missing_hex
                        .into_iter()
                        .filter_map(|h| ContentDigest::from_hex(&h).ok())
                        .collect());
                }
                Ok(digests.to_vec())
            }
            RemoteEndpoint::ArtifactoryOrOci { .. } => {
                let mut missing = Vec::new();
                for &d in digests {
                    let url = self.endpoint.pack_url(org, repo, d)?;
                    let mut req = self.http.head(&url);
                    if let Some(ref tok) = self.bearer_token {
                        req = req.header("Authorization", &format!("Bearer {tok}"));
                    }
                    if req.call().is_err() {
                        missing.push(d);
                    }
                }
                Ok(missing)
            }
            RemoteEndpoint::LocalMirror { root } => {
                let remote = crate::LocalCas::new(root);
                Ok(digests
                    .iter()
                    .copied()
                    .filter(|d| remote.get_pack(*d).is_err())
                    .collect())
            }
        }
    }

    /// Uploads only missing `.fpack` files + (optionally Ed25519-signed) manifest from `LocalCas`.
    pub fn push_cas(
        &self,
        cas: &crate::LocalCas,
        org: &str,
        repo: &str,
        sha: &str,
        signing_key: Option<&SigningKey>,
    ) -> Result<usize, CacheError> {
        if self.access == RemoteAccess::ReadOnly {
            return Err(CacheError::ReadOnlyRemote);
        }
        let mut manifest = cas.load_manifest("latest").unwrap_or_default();
        manifest.unit_pack_refs = cas.read_unit_pack_refs();
        manifest.summary_pack_ref = cas.read_summary_pack_ref();
        manifest.summary_pack_refs = cas.read_summary_pack_refs();

        let mut all_pack_digests = Vec::new();
        for (p, _) in manifest
            .unit_pack_refs
            .iter()
            .chain(manifest.summary_pack_refs.iter())
            .chain(manifest.summary_pack_ref.iter())
        {
            if let Ok(d) = ContentDigest::from_hex(p)
                && !all_pack_digests.contains(&d)
            {
                all_pack_digests.push(d);
            }
        }

        let missing = self.missing_packs(org, repo, &all_pack_digests)?;
        for d in &missing {
            let bytes = cas.get_pack(*d)?;
            self.put_pack(org, repo, &bytes)?;
        }

        if let Some(sk) = signing_key {
            sign_manifest(&mut manifest, sk);
        }
        self.put_manifest(org, repo, sha, &manifest)?;
        Ok(missing.len())
    }

    /// Downloads & verifies a remote `CacheManifest` and hydrates all missing `SummaryPack` +
    /// `UnitPack` archives into `LocalCas` (works under `RemoteAccess::ReadOnly`!).
    pub fn hydrate_cas(
        &self,
        cas: &crate::LocalCas,
        org: &str,
        repo: &str,
        ref_or_sha: &str,
        verifying_key: Option<&VerifyingKey>,
    ) -> Result<usize, CacheError> {
        let manifest = self.get_manifest(org, repo, ref_or_sha, verifying_key)?;
        let mut needed = Vec::new();
        for (p, _) in manifest
            .summary_pack_refs
            .iter()
            .chain(manifest.summary_pack_ref.iter())
            .chain(manifest.unit_pack_refs.iter())
        {
            if let Ok(d) = ContentDigest::from_hex(p)
                && !needed.contains(&d)
            {
                needed.push(d);
            }
        }

        let mut downloaded = 0usize;
        for d in needed {
            if cas.get_pack(d).is_err() {
                let bytes = self.get_pack(org, repo, d)?;
                cas.put_pack(&bytes)?;
                downloaded += 1;
            }
        }
        cas.install_pack_refs_all(
            &manifest.unit_pack_refs,
            &manifest.summary_pack_refs,
            manifest.summary_pack_ref.as_ref(),
        )?;
        cas.save_manifest("latest", &manifest)?;
        Ok(downloaded)
    }

    fn manifest_url(&self, org: &str, repo: &str, ref_or_sha: &str) -> Result<String, CacheError> {
        crate::validate_slug_segment("org", org)?;
        crate::validate_slug_segment("repo", repo)?;
        let encoded_ref = crate::encode_ref_segment(ref_or_sha)?;
        Ok(match &self.endpoint {
            RemoteEndpoint::HibouProxy { base_url } => {
                format!(
                    "{base_url}/api/v1/orgs/github/{org}/repos/{repo}/fouine-cache/manifests/{encoded_ref}"
                )
            }
            RemoteEndpoint::ArtifactoryOrOci { base_url } => {
                format!(
                    "{base_url}/fouine-cas/v1/{org}/{repo}/manifests/commits/{encoded_ref}.manifest.dsse.json"
                )
            }
            RemoteEndpoint::LocalMirror { root } => root
                .join("manifests")
                .join(format!("{encoded_ref}.manifest.json"))
                .display()
                .to_string(),
        })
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

    use fouine_core::DetMap;

    use super::*;
    use crate::{PackEntries, object_digest};

    type MockStore = Arc<Mutex<DetMap<String, Vec<u8>>>>;

    fn spawn_mock_cas_server(tamper_pack: bool) -> (String, thread::JoinHandle<()>, MockStore) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let store: Arc<Mutex<DetMap<String, Vec<u8>>>> = Arc::new(Mutex::new(DetMap::new()));
        let store_bg = Arc::clone(&store);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().take(5).flatten() {
                let mut stream = stream;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;

                loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }

                let Some(he) = header_end else { continue };
                let req_line = String::from_utf8_lossy(&buf[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let path = parts[1].to_string();
                let body = buf[he..he + content_len].to_vec();

                if method == "PUT" {
                    store_bg.lock().unwrap().insert(path, body);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else if method == "GET" {
                    if let Some(mut data) = store_bg.lock().unwrap().get(&path).cloned() {
                        if tamper_pack && path.ends_with(".fpack") && !data.is_empty() {
                            data[0] ^= 0xFF;
                        }
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(resp_hdr.as_bytes());
                        let _ = stream.write_all(&data);
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });

        (format!("http://{addr}"), handle, store)
    }

    #[test]
    fn ed25519_signing_and_live_http_remote_cas_round_trip() {
        let (base_url, _handle, _store) = spawn_mock_cas_server(false);
        let endpoint = RemoteEndpoint::parse(&base_url).unwrap();
        let rw = RemoteCasClient::new(
            endpoint.clone(),
            RemoteAccess::ReadWrite,
            Some("ci-tok".into()),
        )
        .unwrap();
        let ro =
            RemoteCasClient::new(endpoint, RemoteAccess::ReadOnly, Some("dev-tok".into())).unwrap();

        let mut entries = PackEntries::new();
        entries.insert(object_digest(b"summary-bytes"), b"summary-bytes".to_vec());
        let pack = Fpack::encode_zstd(entries).unwrap();

        // ReadOnly client MUST refuse writes without hitting network!
        assert!(matches!(
            ro.put_pack("hibouhq", "hibou", &pack),
            Err(CacheError::ReadOnlyRemote)
        ));

        // CI ReadWrite uploads pack + Ed25519-signed manifest.
        let digest = rw.put_pack("hibouhq", "hibou", &pack).unwrap();
        let fetched = ro.get_pack("hibouhq", "hibou", digest).unwrap();
        assert_eq!(fetched, pack);

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let mut manifest = CacheManifest {
            schema_version: 1,
            commit_sha: Some("abc123".into()),
            engine_digest: "e1".into(),
            rulepack_digest: "r1".into(),
            units: DetMap::new(),
            summaries: DetMap::new(),
            unit_pack_refs: Vec::new(),
            summary_pack_ref: None,
            summary_pack_refs: Vec::new(),
            signature: None,
        };
        sign_manifest(&mut manifest, &sk);
        rw.put_manifest("hibouhq", "hibou", "abc123", &manifest)
            .unwrap();

        let verified = ro
            .get_manifest("hibouhq", "hibou", "abc123", Some(&vk))
            .unwrap();
        assert_eq!(verified, manifest);

        // Tampered manifest fails Ed25519 verification!
        let mut forged = verified;
        forged.rulepack_digest = "evil-pack".into();
        assert!(matches!(
            verify_manifest(&forged, &vk),
            Err(CacheError::InvalidManifestSignature)
        ));
    }

    #[test]
    fn remote_cas_rejects_tampered_pack_bytes_from_storage() {
        let (base_url, _handle, _store) = spawn_mock_cas_server(true);
        let endpoint = RemoteEndpoint::parse(&base_url).unwrap();
        let rw = RemoteCasClient::new(endpoint, RemoteAccess::ReadWrite, None).unwrap();

        let mut entries = PackEntries::new();
        entries.insert(object_digest(b"payload"), b"payload".to_vec());
        let pack = Fpack::encode_zstd(entries).unwrap();
        let digest = rw.put_pack("hibouhq", "hibou", &pack).unwrap();
        assert!(matches!(
            rw.get_pack("hibouhq", "hibou", digest),
            Err(CacheError::PackDigestMismatch)
        ));
    }
}

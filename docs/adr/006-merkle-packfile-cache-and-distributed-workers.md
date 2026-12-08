# ADR-006: Two-tier content-addressed Merkle cache, dual remote backends (`hibou://` & Artifactory/OCI; no presigned URLs), and distributed `fouine worker` protocol

## Status

Proposed (2026-12-07). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §4.4
and depends on [ADR-004](004-compositional-taint-summaries-and-symbol-resolution.md) and
[ADR-005](005-work-stealing-scheduler-and-resource-budgets.md).

## Context

On a 2,000,000 LOC monorepo (~15,000 source/IaC files, ~180,000 callables/resources),
storing 195,000 tiny individual objects (`150 B – 8 KB` each) in a remote object store
fails operationally: 195,000 HTTP `PUT`/`GET` requests drown CI, Hibou, or Artifactory
in TLS/HTTP per-request latency even when total payload size is under 15 MB.

Separately, **presigned S3 URLs are unacceptable** in our security model:
- Hibou's backing S3/SeaweedFS bucket often sits on a private cluster network or locked
  AWS VPC endpoint; presigning forces external bucket exposure.
- Presigned URLs place unrevocable bearer credentials in URL query strings (leaking into
  proxies and CI logs) and bypass inline server-side `BLAKE3` payload verification on
  upload.
- Meanwhile, large enterprises frequently want high-volume binary/cache traffic routed
  through their existing **JFrog Artifactory / Sonatype Nexus / Harbor** infrastructure
  with strict read-only developer/agent credentials and CI-only write/delete credentials.

## Decision

### 1. Zstd Packfile Format + Signed `CacheManifest` (Few-Request Transfer)

Instead of millions of loose remote blobs, `fouine-cache` groups content-addressed
entries into immutable, `zstd`-compressed **Packfiles (`1 – 8 MiB` target size)**:

```text
Packfile (.fpack, content-addressed by BLAKE3 of its canonical uncompressed index+frames):
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Magic "FPK1" (4B) │ Flags (4B) │ EntryCount (u32) │ IndexOffset(u64)│
  ├─────────────────────────────────────────────────────────────────────┤
  │ Zstd Seekable Frames (64 KiB chunks — supports HTTP Range & mmap!)  │
  │   [Entry 0 bytes] [Entry 1 bytes] ... [Entry N bytes]               │
  ├─────────────────────────────────────────────────────────────────────┤
  │ Sorted Binary Index: [ (EntryBlake3_256 (32B), FrameId, Offset, Len) ] │
  │ PackFooter: PackBlake3_256 (32B)                                    │
  └─────────────────────────────────────────────────────────────────────┘
```

**Implementation note:** `fouine-cache` implements `FPK1` with both `zstd`-compressed (`flags = 1`)
and raw (`flags = 0`) frames, strict 32 MiB read bounds, `LocalCas` `UnitFacts` + `SummaryPack`
persistence, `CacheManifest`, `file://` mirror sync enforcing `RemoteAccess::ReadOnly`, and
`RemoteEndpoint` validation for `hibou://` and `https://` Artifactory/OCI (rejecting presigned S3 URLs).

- **`SummaryPack` vs. `UnitPack` separation:**
  - **`SummaryPack`s** hold compact `CallableSummary` + `SymbolDecl` records. For an
    entire 2M-LOC Java monorepo, **all 180,000 summaries compress into a single `~3–6 MiB`
    `SummaryPack`**! That means a developer laptop (`hibou scan --local`) or `fouine lsp`
    hydrates the **entire monorepo's cross-file taint summaries in ONE `3–6 MiB` HTTP
    `GET` (`< 200 ms`)**, needing `UnitPack`s *only* for the handful of callables that
    actually participate in a firing witness trace!
  - **`UnitPack`s** hold Stage 1 `UnitFacts` (`CallableIr` + `SpanTable`), partitioned
    deterministically by directory/hash prefix (`~8–16` packs of `~2–4 MiB` for 2M LOC).
- **Signed `CacheManifest`:**
  - JSON/postcard document mapping `(RepoPath -> file_blake3, unit_key, pack_digest)` and
    `(CallableId -> summary_key, summary_digest, pack_digest)` for a commit `C`, bound to
    `(repo_id, commit_sha, fouine_engine_digest, rpack_digest)`.
  - Signed by CI/Hibou (`Ed25519` / Sigstore `cosign` DSSE envelope) so untrusted readers
    verify manifest authenticity before trusting any summary digest, and verify
    `BLAKE3(entry_bytes) == expected_digest` on every unpacked item.

### 2. Two Operator-Selectable Remote CAS Backends (Zero Presigned URLs)

Both backends speak a single trait (`RemoteCasBackend`) over standard HTTPS (`rustls`)
with **zero presigned S3 URLs**:

#### Option A — Hibou-Streamed HTTPS Proxy (`hibou://`, Default Zero-Extra-Infra)

Reuses Hibou's existing API server, `hibou login` / `HIBOU_TOKEN` authentication
([Hibou ADR-020](https://github.com/hibouhq/hibou/blob/main/docs/adr/020-fine-grained-api-tokens.md),
[ADR-043](https://github.com/hibouhq/hibou/blob/main/docs/adr/043-cli-browser-login-device-flow.md)), and private
`internal/objstore` (`S3Store` / SeaweedFS):

```text
GET  /api/v1/orgs/{provider}/{slug}/repos/{repo}/fouine-cache/manifests/{ref_or_sha}
POST /api/v1/orgs/{provider}/{slug}/repos/{repo}/fouine-cache/packs/missing   (batch existence check)
GET  /api/v1/orgs/{provider}/{slug}/repos/{repo}/fouine-cache/packs/{blake3}  (streamed read; Range supported)
PUT  /api/v1/orgs/{provider}/{slug}/repos/{repo}/fouine-cache/packs/{blake3}  (plan-bound CI write only)
PUT  /api/v1/orgs/{provider}/{slug}/repos/{repo}/fouine-cache/manifests/{sha} (plan-bound CI write only)
```

- **Server-side stream verification:** On `PUT .../packs/{blake3}`, Hibou wraps the
  request `io.Reader` in a streaming `BLAKE3` hasher + `io.LimitReader` (`max 32 MiB`),
  streams to a staging key in `objstore`, and promotes to the immutable CAS key **only**
  if `computed_blake3 == path_blake3`. Corrupt or oversized streams are aborted mid-flight.
- **Strict RBAC:** Any user/token with `vulnerabilities:read` / repo read on that
  repository may `GET` manifests and packs. **Only** a token bound to an active Hibou
  `scan_plan` job on a protected/configured cache-writer branch (typically `main` and
  `release/*`) may `PUT`. Revoking a token takes effect on the very next HTTP request.

#### Option B — Direct Enterprise Artifact Repository (`https://` Artifactory Generic / OCI)

Offloads **100% of packfile bandwidth** from the Hibou server onto existing enterprise
storage (JFrog Artifactory Generic repository, Nexus Raw repository, or OCI Registry
blobs via Harbor/GHCR/Artifactory):

```text
<base-url>/fouine-cas/v1/<org>/<repo>/
  ├── packs/b3/<first-2-hex>/<blake3>.fpack
  └── manifests/commits/<commit_sha>.manifest.dsse.json
  └── manifests/refs/<url-encoded-branch>.latest.json
```

- **Least-privilege credential split enforced by Artifactory / Registry ACLs:**
  - **Developers, `fouine lsp`, AI coding agents, and PR CI jobs:** Configured with
    **read-only** repository credentials (reusing `~/.netrc`, Docker/OCI credential
    helpers, or `FOUINE_CACHE_READ_TOKEN`). Even if an agent or laptop is compromised,
    it physically cannot write or overwrite remote packs.
  - **Trusted default-branch CI (`fouine scan` / `fouine worker`):** Uses a CI-scoped
    **write-only / deploy** token (`PUT` immutable packs + signed manifest).
  - **Retention / GC (`fouine cache gc` or Hibou scheduled cleanup):** Uses an admin
    **delete** token to prune unreferenced packs older than `retention_days` (e.g., 30d).
- **Cryptographic defense-in-depth:** Because manifests carry an `Ed25519` / `cosign`
  signature from trusted CI (verified against the public key pinned in `.hibou.yaml` /
  Hibou org policy) and every pack entry is `BLAKE3`-verified on read, storage-layer
  compromise still cannot forge a clean scan without the CI signing key.

*(Air-gapped / single-machine setups additionally support `file:///path/to/cas` using
the identical packfile layout.)*

### 3. Stateless Distributed Worker Sharding (`fouine worker`)

For cold baselines or nightly sweeps on multi-million-LOC monorepos, `N` stateless
`fouine worker` processes on separate CI runners coordinate without inter-worker RPC:

1. **Deterministic Shard Partitioning (Zero Coordinator Needed for Stage 1):**
   - Given `--shard-index k --shard-total N` (native to GitHub Actions `strategy.matrix`,
     GitLab `parallel: N`, and Kubernetes Indexed Jobs!), worker `k` processes files
     where `ConsistentBucket(RepoPath, file_bytes_estimate) == k`, balancing total byte
     volume across all `N` workers within `< 2%` variance and uploading its `UnitPack`s
     to the shared CAS.
2. **Stage 2 Level-Synchronous / Lease Sharding:**
   - For repos up to ~3M LOC, Stage 2 over compact `UnitFacts` takes `< 5–10 s` on a
     single merge job that pulls the `N` Stage 1 `UnitPack`s (because Stage 1 parsing +
     AST matching + CFG lowering is ~80% of cold runtime!).
   - For extreme monorepos (`5M–20M+ LOC`) or high-rulecount runs, workers claim SCC
     batches level-by-level (`L_0`, then `L_1`, …) via atomic CAS lease files or Hibou's
     Postgres `FOR UPDATE SKIP LOCKED` job queue, producing byte-identical `SummaryPack`s
     regardless of which worker claimed which SCC batch.

## Consequences

- **1 HTTP GET (`~3–6 MiB`)** warms cross-file taint summaries for a 2,000,000 LOC
  monorepo on any developer laptop, IDE, or PR runner.
- Operators choose freely between **zero-setup Hibou streaming** (Option A) and **zero-
  Hibou-bandwidth Artifactory/OCI offload** (Option B), with zero presigned S3 URL exposure
  in either mode.

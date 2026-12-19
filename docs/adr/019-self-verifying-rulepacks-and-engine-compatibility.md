# ADR-019 — Portable rulepacks, separate tests and engine compatibility

## Status

Proposed (2026-12-18).

- Amends and extends [ADR-011](011-verification-fuzzing-and-soundness-proofs.md) (Gate 6 + adding Gate 8) and [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) (§3, §4.1, §4.4).
- Pairs with [ADR-018](018-cross-file-effective-iac-build-and-deployment-graph.md) (cross-file effective-state IaC graph) and Hibou [`ADR-071`](https://github.com/hibouhq/hibou/blob/main/docs/adr/071-rulepack-store-and-engine-upgrade-governance.md) (two-layer rulepack store and automated engine/rulepack upgrade verification).

---

## Context

Under [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md), anyone can author, compile, and distribute `.rpack` rulepacks and taint models outside `hibouhq/fouine`. The `fouine` engine and external rulepacks therefore evolve on **independent schedules in separate organizations**.

## Decision

**Implementation status, 2026-12-19.** The v2 runtime, loader checks and local
source verification are implemented. Signed test companions, automatic engine
floor derivation, the verification matrix and the expanded publishing commands
below remain proposals.

### 1. Keep test data out of the scan artifact

Use only FRPK v2 for the pre-GA runtime. A signed release manifest binds its SHA-256,
size, namespace, version, license and compatibility metadata to an **optional
separate test blob** by digest and length. Use distinct OCI descriptors. A file
export can carry both beside the signed manifest. Pin the manifest digest.
Scan, diff and LSP fetch only runtime bytes. Verification explicitly fetches
tests, or uses a pre-imported pair offline. A missing required blob fails
verification. Changing tests invalidates verification without invalidating the
compiled matcher cache. Never trust a test reference from an unrelated release.

FRPK v2 stores `FRPK`, a big-endian u32 equal to 2, then one zstd frame
containing compiled JSON. The writer emits a checksum. The loader caps the
artifact at 16 MiB, decoded JSON at 128 MiB and decoder window at 8 MiB.
It rejects v1, plain JSON, trailing frames and conflicting schema versions.
Compiled rules, models, exclusions and release metadata travel together.
The loader reconstructs digests, derived taint specs and matcher indexes.
Sources and tests travel separately. Signatures and release descriptors are
separate concerns. The decoder does not authenticate the publisher.

**Migration before GA** requires original source. Recompile, verify, publish
under a fresh version and update pins. Keep the previous engine and matching
pack together for rollback. There is no dual reader. The YAML API version
remains independent. `rules show` and `rules diff --patch` display compiled
definitions. Review source-only changes in version control.

### 2. External authors and compatible engines

Repo rules work locally without a manifest. Managed scans use approved
target-branch rules and a pinned stack. Publishing requires only

```yaml
name: acme/payments
version: 0.4.2
license: Apache-2.0
```

Derive the minimum as the maximum introduction version of the wire format,
DSL, operators, languages, models and facts actually used. Include implicit
defaults and inspect the source before lowering erases features. Reject
unknowns, allow authors to raise the floor and recompute it on admission.
OCI annotations are discovery hints. FRPK v2 enforces a minimum of 0.1.0
on write and admission. An author may raise this floor. Automatic upgrades
select stable releases. Engine requirements and explicit prerelease pins
use SemVer precedence including prerelease identifiers. Feature-by-feature
derivation and testing multiple engine binaries remain open.

A pack is portable across engines supporting its format, DSL and capabilities
within the maintained support window. Publish the oldest maintained engine,
stable and candidate digests with results for each release. Test at the
declared minimum if available. Mark untested versions explicitly. Reject
unsupported combinations with the offending feature and nearest compatible
release. Never silently omit a managed pack or assume all future majors work.

### 3. Fact compatibility and semantics (Gate 8)

Snapshot the schema including types, units, defaults, unknowns, edges and
cardinality. Within v2 keep old facts populated and introduce new names for
changed meaning. After GA, require a documented migration policy before breaking changes. Diff golden facts AND normalized
findings (locations, traces, suppressions, fingerprints and severity) on the
same cases across old and new binaries. New facts can change negative joins.
Schema equality and author-supplied tests alone cannot prove equivalence.

### 4. Case isolation and verification

Keep existing sibling fixtures. Each `tests/<case>/` is one isolated workspace
through the real pipeline, including cross-file taint and ADR-018 variants.
Require a positive and a safe look-alike per published rule, exact expected
locations and no unexpected results in scope. Assert the rule ran and the
target parsed. Skipped, empty, timed-out or truncated cases cannot pass.
Test model packs with end-to-end flows. Batch by workspace, compile once,
bound parallelism and record wall time per suite.

Package only explicitly selected synthetic fixture files. Preview paths and
sizes before publication. Reject secrets, traversal, links, duplicate paths,
special files, expansion bombs and excessive file counts. Never run fixture
scripts, plugins or package managers. Private authors can omit tests and
supply an independently pinned internal suite. Mark these results separately.

### 5. Workflow and release checks

Authors use `fouine rules init`, `test` (keep `verify` as alias) and `publish`.
Consumers use `search`, `add` and `upgrade --dry-run`. Pin digests in config.
Run the default suite and a bounded representative set for release candidates.
Verify changed community packs separately. Publish failures against exact
engine digests. A broken third-party artifact cannot veto an engine security
release. Hibou validates private bindings before activation (Hibou ADR-071).

### 6. Scale evidence and performance budget

Measured here on Linux x86-64, release build, fresh process per load, warm
filesystem, median of three loads and maximum RSS of those three. Each rule
has a unique Java method token and short repeated metadata. FRPK v2 excludes
YAML, test fixtures and OCI metadata. These local runs measure admission,
before any queries have populated the lazy matcher cache.

| Rules | Pattern | FRPK bytes | Decoded JSON bytes | Load ms | Peak KiB | 100 negative probes ms |
|---:|---|---:|---:|---:|---:|---:|
| 10,000 | structural | 169,040 | 3,337,937 | 77.33 | 27,756 | 0.04 |
| 10,000 | regex | 136,063 | 2,267,937 | 283.69 | 24,452 | 0.01 |
| 20,000 | structural | 342,471 | 6,697,937 | 135.09 | 51,696 | 0.40 |
| 20,000 | regex | 282,812 | 4,557,937 | 562.28 | 41,020 | 0.01 |

Reproduce from the repository root with [pack_scale](../../crates/fouine-rules/examples/pack_scale.rs).

```sh
cargo build --locked --release -p fouine-rules --example pack_scale
exe=target/release/examples/pack_scale
dir=$(mktemp -d)
for n in 10000 20000; do
  for kind in literal regex; do
    file="$dir/$n-$kind.rpack"
    "$exe" build "$file" "$n" "$kind"
    for run in 1 2 3; do /usr/bin/time -f '%M KiB' "$exe" load "$file"; done
    "$exe" probe "$file"
    if [ "$kind" = regex ]; then
      for run in 1 2 3; do /usr/bin/time -f '%M KiB' "$exe" activate "$file"; done
    fi
  done
done
```

Probes time only CST eligibility and standalone regex matching on 100 identical
1,050-byte negative inputs, followed by an untimed positive sanity check.
The earlier v1 20k regex run used 670,834 bytes, 896 ms and 439,608 KiB.
The v2 reader validates large regex sets in at most four concurrent chunks.
Mandatory literals select candidates. Uncertain expressions run unconditionally
and saturated searches fall back to the full bucket. Only matches reaching
evaluation populate the regex cache. Peak RSS can rise substantially when
many patterns activate. The earlier 20k structural load took 77 ms. Rebuilding
derived data and identities costs time. These observations come from separate
runs and do not establish end-to-end performance.

The activation test groups 64 different calls per input and checks one hit
per rule across a full pass. It repeats the pass in the same process. Times
exclude admission. The table gives medians and maximum process RSS over
three runs with other workspace tests running.

| Regex rules | First pass ms | Repeat ms | Peak KiB |
|---:|---:|---:|---:|
| 10,000 | 525.29 | 14.08 | 265,148 |
| 20,000 | 1,068.36 | 28.10 | 521,460 |

For a language or global bucket with at least 512 entries, skip lazy DFA
caches for rules selected by a mandatory literal. Keep default acceleration
for unconditional searches. A single earlier v2 run with default caches
peaked at 870,240 KiB for 20k rules. The lower peak still leaves little room
in a 512 MiB worker. This threshold is a tuning choice, not a memory cap.
Long inputs with frequent candidate hits may favor the default DFA.

Before claiming capacity, benchmark real mixed packs and high-entropy messages,
taint, graph and secret rules, identical literals, hit-heavy and no-literal regexes.
Include cold CLI, warm worker, LSP startup and edit p95, merged stacks, cache
misses, threads, fixture bytes and peak RSS under concurrency. Compare identical
runtime digests with tests present and absent. Require zero test blob reads,
identical output and no reproducible >5% regression against pinned baselines
over 30 runs. Record hardware, build, raw samples and variance. Fail admission
on resource overflow and report incomplete coverage.

## Consequences

There is one extra descriptor to distribute at verification time. Normal scans
do not depend on fixture availability. Signed versions can share runtime bytes.
Report verified combinations and costs instead of predicting compatibility.

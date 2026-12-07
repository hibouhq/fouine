# ADR-005: Work-stealing scheduler, streaming arena memory model, cgroup v2 auto-tuning, and deterministic resource backpressure

## Status

Proposed (2026-12-07). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §4.5
and depends on [ADR-004](004-compositional-taint-summaries-and-symbol-resolution.md).

## Context

Incumbent SAST scanners degrade CI pipelines in two opposite ways:

1. **Under-utilizing CPUs through serial "sensors":** SonarQube executes `JavaSensor`,
   `JsTsSensor`, `IaCSensor`, coverage import, and finally `UcfgSensor` (`sonar-security`)
   in sequence — leaving `N - 1` cores idle during single-threaded barriers and forcing
   the entire scan to wait for compilation and unit tests to finish.
2. **Over-allocating RAM and crashing CI containers (`exit 137`):** Top-down taint
   engines hold the entire repository's method CFGs in memory at once (8–24+ GB on 2M
   LOC). Inside Kubernetes/Docker CI runners, tools that blindly read host `nproc` spawn
   64 worker threads inside a 2-vCPU / 2-GiB pod, multiplying thread-local memory and
   triggering either kernel OOM kills or **silent, non-deterministic path truncation**.

`fouine` must run as fast as hardware allows while honoring strict CPU and RAM ceilings —
**and** obey the **Golden Determinism Invariant**: *changing CPU count or available RAM
may change wall-clock duration and disk spill volume, never the emitted findings.*

## Decision

### 1. Unified LPT Work-Stealing Pipeline with Cross-Domain Overlap

There are no per-language sequential "sensors". Execution uses one bounded `rayon`
thread-pool shared across all active Code and IaC frontends:

```text
  File Discovery (parallel git-aware walk, excludes vendored/generated per policy)
         │
         ▼  Sorted by EstimatedCost = file_bytes × language_cost_weight (LPT: largest first!)
  ┌──────────────────────────────────────────────────────────────────────────────┐
  │ Stage 1 Queue: Java · Go · Rust · JS/TS · Helm · K8s · Terraform · Docker    │
  └──────┬───────────────────────────┬───────────────────────────┬───────────────┘
         │ (as soon as all IaC       │ (as soon as all Go/Rust   │ (Java finishes
         │  files finish Stage 1)    │  files finish Stage 1)    │  Stage 1)
         ▼                           ▼                           ▼
  [IaC Stage 2 SCC DAG]     [Go/Rust Stage 2 SCC DAG]   [Java Stage 2 SCC DAG]
         └───────────────────────────┴───────────────────────────┘
                                     │
                                     ▼
                     Deterministic Witness Stitch + SARIF Writer
```

- **Longest-Processing-Time-First (LPT) scheduling:** Sorting Stage 1 inputs descending
  by `file_bytes × weight` ensures massive generated or legacy files (e.g., 20,000-line
  parser/DTO classes) start at `t = 0`, eliminating single-core straggler tails.
- **Per-Domain Stage 1 → Stage 2 Overlap:** Each independent symbol universe (`Java`,
  `Go`, `Rust`, `JS/TS`, `IaC`) tracks an atomic `remaining_stage1_files` counter. The
  instant a domain's counter hits `0`, its Stage 2 symbol resolution and Tarjan SCC DAG
  tasks enqueue onto the same work-stealing pool without waiting for larger domains to
  finish Stage 1.

### 2. Streaming Arena + Mmap Spill Memory Architecture (~400 MB Steady-State on 2M LOC)

Whole-program ASTs and CFGs **never** coexist in heap memory:

1. **Transient `tree-sitter` CST:** Parsed inside a worker thread, lowered into
   `UnitFacts` + `FlowIr` in milliseconds, and dropped immediately (`Tree` freed before
   the worker pulls the next file).
2. **`UnitFacts` Written Directly to Local Pack Segments:** Serialized `UnitFacts`
   (including `CallableIr` and `SpanTable`) append to an on-disk CAS segment mapped
   read-only via `memmap2` (or `pread` when `--no-mmap` is set). The OS page cache holds
   hot pages automatically and reclaims cold pages cleanly under pressure without RSS
   bloat.
3. **Per-Worker Reusable Bump Arenas (`bumpalo`):** During Stage 2 SCC solving, each
   worker thread owns a thread-local `bumpalo::Bump` arena (`256 KiB` default capacity)
   for CFG lattice bitsets and worklists. As soon as one callable/SCC produces its
   compact `CallableSummary` (`~64–256 bytes`), `arena.reset()` reclaims 100% of scratch
   memory in `O(1)` pointer reset with zero allocator lock contention.
4. **Topological Reference-Counted Summary Eviction:** Every SCC tracks
   `remaining_in_repo_callers: AtomicU32`. Once all callers in higher DAG levels have
   read an `L_i` summary (and the summary is persisted in the local CAS pack), its
   in-memory entry is eligible for immediate eviction.

### 3. Container-Aware CPU & Memory Discovery

On startup, `fouine-scheduler` resolves effective resource limits in strict precedence
order: **CLI flag → `FOUINE_*` env var → container cgroup limit → host hardware**:

1. **Effective CPUs (`--jobs / -j`, `FOUINE_MAX_CPUS`):**
   - On Linux, reads cgroup v2 `/sys/fs/cgroup/cpu.max` (`quota / period`, `ceil`ed to
     integer ≥ 1), cgroup v1 `cpu.cfs_quota_us / cpu.cfs_period_us`, and
     `sched_getaffinity(0)`, taking the **minimum** of all active constraints before
     falling back to `std::thread::available_parallelism()`.
2. **Effective Memory Ceiling (`--max-memory`, `FOUINE_MAX_MEMORY`):**
   - On Linux, reads cgroup v2 `/sys/fs/cgroup/memory.max` (and parent hierarchy if
     nested) or cgroup v1 `memory.limit_in_bytes`, setting the default budget to
     **`80%` of the container ceiling** (leaving 20% headroom for OS page tables, binary
     text, and `tree-sitter` C stacks).
3. **Named Profiles (`--profile`):**
   - `ci-fast`: `jobs = effective_cpus`, `max_memory = 80% cgroup/RAM`.
   - `balanced` *(CLI default)*: `jobs = effective_cpus`, `max_memory = min(4 GiB, 70% RAM)`.
   - `low-resource`: `jobs = min(2, effective_cpus)`, `max_memory = 768 MiB`, aggressive
     summary eviction.
   - `ide-background` *(`fouine lsp` default)*: `jobs = clamp(effective_cpus / 4, 1, 4)`,
     `max_memory = 512 MiB`, lowered OS thread priority (`nice +10` / Windows background
     priority) so typing and IDE builds never contend for CPU.

### 4. Deterministic Memory Backpressure vs. Hardware-Independent Logical Fuel

A lightweight `CountingAllocator` wraps `mimalloc` (tracking `live_heap_bytes` via
thread-batched atomic counters with `< 1%` overhead) and drives a four-band backpressure
controller:

| Heap Usage (% of `--max-memory`) | Scheduler Action | Effect on Analysis Output |
|---|---|---|
| **`< 75%` (`Normal`)** | Full `jobs` concurrency; keep hot `Summary` table in RAM | **Identical** |
| **`75% – 85%` (`EvictWarm`)** | Flush completed `UnitFacts` write buffers; evict `Summary` entries whose `remaining_callers == 0` | **Identical** |
| **`85% – 92%` (`ThrottleTasks`)** | Park worker permits (`active_permits` stepped down to `max(1, jobs / 4)`); shrink thread-local `bumpalo` excess capacity (`reset_to_cap(256 KiB)`) | **Identical** (trades speed for lower peak RSS) |
| **`> 92%` (`SingleThreadSpill`)** | Serialize active SCC evaluation to `1` permit; read callee summaries on demand from disk CAS | **Identical** |

**Strict Ban on Wall-Clock Per-Rule Timeouts:**
Unlike Semgrep (`--timeout 5`) and SonarQube, `fouine` **never** aborts an individual
rule or taint path based on wall-clock seconds or available RAM. Pathological inputs are
bounded exclusively by **deterministic, hardware-independent logical fuel counters**
recorded in the rulepack config digest:
- `max_file_bytes = 4 MiB`
- `max_cfg_blocks_per_callable = 4_096`
- `max_access_path_depth = 4`
- `max_scc_fixpoint_iterations = 64`
- `max_helm_tpl_expansions = 1_024` / `max_helm_rendered_bytes = 16 MiB`

If any fuel limit trips, `fouine` emits a deterministic SARIF `toolExecutionNotification`
(`SkipReasonResourceLimit`) naming the exact file/symbol so Hibou
([ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md)) marks prior findings on
that file `not_rechecked` rather than falsely `fixed`. An optional whole-process
`--wall-timeout` kills the entire CLI invocation with a non-zero error exit code if a CI
pipeline hangs — never emitting a partial "clean" report.

## Consequences

- `fouine --max-memory 512M -j 1` and `fouine --max-memory 16G -j 16` are guaranteed by
  construction (and tested in CI Gate 2, [ADR-011](011-verification-fuzzing-and-soundness-proofs.md))
  to emit **byte-identical SARIF**.
- Small self-hosted Kubernetes runners (`1–2 vCPU`, `1–2 GiB RAM`) can scan massive
  monorepos reliably without `OOMKilled` failures.

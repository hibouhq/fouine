# Landscape: what already exists, what we reuse, and naming

Surveyed **2026-12-07** against upstream repositories, source files, GitHub releases,
`crates.io`, and Hibou's existing scanner audit
([`SAST-SCANNERS.md`](https://github.com/hibouhq/hibou/blob/main/docs/SAST-SCANNERS.md)
and [`COMPARISON.md`](https://github.com/hibouhq/hibou/blob/main/docs/COMPARISON.md)).

The purpose of this document is not marketing. It is to answer honestly: **can we embed,
fork, or wrap an existing tool instead of building a new engine?**

---

## 1. SAST & Code-Analysis Engines (verified 2026-12-07)

Marks: ● yes · ◐ partial / heuristic / limited · ○ no · 💰 gated behind commercial / non-OSI licence.

| Engine | Lang / Core | License | Latest checked (2026-12-07) | Java / Go / Rust / JS-TS taint | Cross-file taint model | Shared / incremental cache | IaC (Helm / TF / K8s / Docker) | Live IDE / LSP recheck | Hibou SARIF (`inSource` + reason, `codeFlows`, FP) |
|---|---|---|---|---|---|---|---|---|---|
| [**GitHub CodeQL**](https://github.com/github/codeql) | C++ / Datalog + Java | MIT queries; 💰 **proprietary CLI engine** (GHAS license required for private production repos) | CLI `v2.27.6` (2026-11-24) | ● Java, Go, Rust, JS/TS | ● whole-program relational DB + Datalog taint | ○ builds multi-GB per-repo DB from scratch (`database create` + `analyze`); not shardable | ○ GitHub Actions YAML only (no Helm/TF/K8s/Docker) | ○ manual VS Code query runner only (no live edit recheck) | ◐ `codeFlows` + zero-padded `cwe-079` tags; no `inSource` suppression tracking |
| [**OpenGrep**](https://github.com/opengrep/opengrep) | OCaml + `tree-sitter` | LGPL-2.1 (rules: `NOASSERTION` / LGPL fork) | `v2.1.0` (2026-11-25) | ◐ Java, Go, JS/TS; Rust patterns mostly | ◐ `--enable-interfile` landed in `v2.0.0` (2026-11-13); whole-repo in-memory | ○ none (re-runs from scratch; ~160 MB binary, multi-GB RAM on 2M LOC) | ◐ single-file YAML/HCL/Docker AST only; no Helm render or K8s/TF graph | ◐ basic CLI/LSP, no incremental cross-file Salsa cache | ◐ `matchBasedId/v1`, `inSource` **without** justification |
| [**Semgrep CE / Pro**](https://github.com/semgrep/semgrep) | OCaml + Python | LGPL-2.1 CE; 💰 Pro engine & Registry rules non-OSI | `v1.188.0` (2026-12-02) | 💰 cross-file in paid Pro only | 💰 proprietary Pro interfile | ○ no open shared remote summary cache | ◐ single-file OSS rules | 💰 Pro extension | ○ logged-out `"requires login"` fingerprint breaks ingestion |
| [**Sighthound**](https://github.com/Corgea/Sighthound) | **Rust** + `tree-sitter` | **MIT** (engine + 86 `.ron` rules) | `0.1.3` / tag `1.0` (pushed 2026-12-06) | ◐ Java, Go, JS/TS intra-file; **○ no Rust** | ◐ `multifile_taint.rs`: Python/JS import map + sink walk; no summaries, no SCCs | ○ in-memory per run only | ○ Dockerfile/HCL/Helm absent | ○ CLI only | ○ collapses `ruleId` to `cwe-N`; drops `codeFlows`; no suppressions; no FP |
| [**Foxguard (`0security`)**](https://github.com/0sec-labs/0security) | **Rust** + `tree-sitter` | **MIT OR Apache-2.0** | `0.14.3` (pushed 2026-12-07, 1.7k★) | ◐ Java, Go, JS/TS; **○ no Rust taint** | ◐ flow-insensitive; Java resolves helper calls by **bare method name in same directory only**; no `obj.method()` dispatch | ○ none (`foxguard diff` scans changed files without sound taint invalidation) | ◐ single-file HCL, YAML, Containerfile; no Helm render or TF/K8s graph | ◐ MCP + VS Code wrapper over CLI JSON | ◐ SARIF 2.1.0; custom baseline `.foxguard.yml` |
| [**Qryon**](https://github.com/bumahkib7/qryon) | **Rust** + `tree-sitter` | **MIT OR Apache-2.0** | `0.20.1` (10★, early) | ◐ multi-language | ◐ callgraph + flow prototype | ❌ **unsound**: caches `{fxhash}.json` *per file* via non-deterministic `DefaultHasher` | ◐ HCL/YAML only (`tree-sitter-dockerfile` disabled) | ◐ `qryon-lsp` file-level | ◐ SARIF output |
| [**ast-grep**](https://github.com/ast-grep/ast-grep) | **Rust** + `tree-sitter` | **MIT** | `0.51.3` (2026-11-16) | ○ structural AST only (no taint/CFG) | ○ none | ○ none needed for single-file AST | ◐ YAML/HCL structural patterns only | ● fast structural LSP | ○ no security `codeFlows` / CWE model |
| [**Bearer CLI**](https://github.com/Bearer/bearer) | **Go** (not Rust) + `tree-sitter` | 💰 **Elastic License 2.0** (non-OSI) | `v2.1.3` (2026-10-28) | ◐ JS/TS, Java, Go, Ruby, PHP; no Rust | ◐ data-type detectors + shallow import tracking | ○ none | ○ none | ○ none | ❌ licence incompatible with open self-hosted/managed use |
| [**Meta Infer**](https://github.com/facebook/infer) | OCaml | **MIT** | `v1.3.0` (2026-05-12) | ◐ Java, C/C++, ObjC, Erlang (Pulse); no Go/Rust/TS | ● **gold-standard compositional summaries** (Pulse / biabduction) | ● local incremental DB (`--reactive`), captura requires build integration | ○ none | ○ build-hook oriented | ◐ SARIF / JSON, requires full compiler capture (`javac`/`clang`) |
| [**SpotBugs + FSB**](https://github.com/spotbugs/spotbugs) | Java bytecode | LGPL-2.1 / LGPL-3.0 | `4.10.5` / `1.14.0` | ◐ JVM bytecode only | ● method summaries on `.class` bytecode | ○ requires full/module Maven/Gradle compile first | ○ none | ◐ heavy IDE plugins | ○ drops `@SuppressFBWarnings` and justifications; no FP |
| [**gosec**](https://github.com/securego/gosec) | Go SSA | Apache-2.0 | `v2.30.0` (2026-12-07) | ◐ Go only (`G7xx` SSA taint) | ● intra/inter-procedural Go SSA (needs type-checking packages) | ○ none | ○ none | ○ via golangci-lint | ● gold-standard `inSource` + justification (`-track-suppressions`) |
| [**Joern**](https://github.com/joernio/joern) | Scala / JVM (`flatgraph`) | Apache-2.0 | `v4.0.703` (2026-12-07) | ● C/C++, Java, JS/TS, Go, Python, Kotlin | ● whole-program CPG traversal | ○ heavy multi-GB CPG materialization; not shardable/early-cutoff | ○ none | ○ interactive shell / batch | ◐ SARIF |

### Key empirical findings from reading source (not marketing READMEs)

1. **`Foxguard` (`0sec-labs/0security/packages/foxguard`) proves Semgrep YAML
   compatibility in Rust is completely viable** — its `src/rules/semgrep_compat.rs`
   loads **98.2% (2,106 / 2,144)** of the public Semgrep rule snapshot, with only 37
   complex taint shapes and 1 generic rule skipped (`docs/parity/registry-coverage.md`).
   *Why we cannot simply adopt Foxguard as our engine:* its own `docs/taint-tracking.md`
   documents that its taint is **flow-insensitive**, has **no Rust taint engine**, does
   not resolve `obj.method()` instance calls in summaries, resolves Java cross-file
   calls **only by bare method name within the same directory** (which breaks on any
   multi-package enterprise Java codebase), and has **no persistent/remote summary cache
   or IaC graph**.
2. **`Qryon` (`crates/analyzer/src/cache.rs`) illustrates the exact caching trap to
   avoid:** caching findings by single-file content hash (`{hash}.json`) using
   `std::hash::DefaultHasher`. In cross-file taint, editing a sanitizer or return path
   in `AuthHelper.java` leaves `LoginController.java`'s file hash unchanged — producing
   silent false negatives and non-deterministic hashes across Rust toolchains.
3. **`Sighthound` (`Corgea/Sighthound`)** is clean MIT Rust code with useful test
   fixtures and 86 `.ron` rules, but has no CFG, no compositional summaries, no Rust
   support, no cache, and incomplete SARIF (`ruleId` collapsed to CWE, no `codeFlows`,
   no suppressions).
4. **`OpenGrep v2.0.0–v2.1.0`** legitimately closed two Semgrep CE gaps in November 2026:
   landing opt-in `--enable-interfile` (#779) and deleting Python (`pattern-where-python`,
   #827). Its remaining limits are structural to its OCaml whole-program architecture:
   no shared remote summary cache, no distributed SCC workers across runners, heavy RAM
   on multi-million-LOC Java monorepos, no sub-50ms IDE cross-file invalidation, and no
   Helm/Terraform/K8s semantic graph.
5. **`github/stack-graphs` was archived on 2025-09-09** (last release `v0.10.0` in Dec
   2024). Treat it as conceptual prior art for scope graphs, **never** as a crate
   dependency. By contrast, [`scip-code/scip`](https://github.com/scip-code/scip)
   (`v0.10.0`, Apache-2.0, active) is thriving and ideal as an *optional* compiler-grade
   symbol import when CI already builds one.

---

## 2. Infrastructure-as-Code (IaC) Scanners & Rust Crates

| Tool / Crate | Language & License | Strengths | Why it does not cover our target alone |
|---|---|---|---|
| [**Trivy**](https://github.com/aquasecurity/trivy) | Go + OPA/Rego (Apache-2.0) | Mature K8s, Helm, Terraform, Dockerfile misconfig rules | Go binary; no shared incremental Merkle summary cache; poor line-level dual provenance from rendered Helm templates back to `values.yaml`; no inline justification in SARIF suppressions |
| [**KICS**](https://github.com/Checkmarx/kics) | Go + Rego (Apache-2.0) | 2,000+ IaC queries | Drops suppressions & `similarityID` in SARIF ([`SAST-SCANNERS.md`](https://github.com/hibouhq/hibou/blob/main/docs/SAST-SCANNERS.md)); slow Rego evaluation per run; no incremental IDE graph |
| [**Checkov**](https://github.com/bridgecrewio/checkov) | Python (Apache-2.0) | Strong cross-resource graph rules for TF/K8s | Python runtime overhead; slow on large infra monorepos; separate toolchain from SAST |
| [`hcl-rs`](https://github.com/martinohmann/hcl-rs) | Rust crate (`0.20.1`, Apache-2.0, 4.4M dl) | Active HCL2 parser & expression evaluator | **Building block — reuse** alongside `tree-sitter-hcl` (Apache-2.0) for exact spans |
| [`regorus`](https://github.com/microsoft/regorus) | Rust crate (`0.15.0`, **MIT** verified, 10.4M dl) | Microsoft's fast pure-Rust OPA/Rego engine | **Building block — reuse** as an optional compatibility bridge for existing Rego policies |
| [`gtmpl-rust`](https://github.com/fiji-flo/gtmpl-rust) | Rust crate (`0.7.1`, last updated 2021-08) | Go `text/template` parser | **Do not use** — unmaintained since 2021, lacks Sprig/Helm builtins (`include`, `tpl`, `toYaml`), and discards byte-span provenance |

---

## 3. Building blocks we stand on (not rebuild)

| Crate / Project | Version & License (2026-12-07) | Role in `fouine` |
|---|---|---|
| [`tree-sitter`](https://github.com/tree-sitter/tree-sitter) + Tier-1 grammars (`java`, `go`, `rust`, `typescript`, `yaml`, `hcl`, `dockerfile`) | `0.25–0.27`, MIT / Apache-2.0 | Incremental fault-tolerant parsing (`<1 ms` IDE `Tree::edit`) across code and infra |
| [`ast-grep-core`](https://crates.io/crates/ast-grep-core) | `0.51.3`, MIT | Structural AST pattern matching primitives & metavariable inspiration |
| [`salsa`](https://github.com/salsa-rs/salsa) | `0.28.7`, Apache-2.0 | Battle-tested (`rust-analyzer`, Astral `ty`) in-memory demand-driven query DB with automatic **early cutoff** for `fouine lsp` |
| [`oxc`](https://github.com/oxc-project/oxc) | `1.97.0`, MIT | Reference / optional high-speed JS/TS lexical scope, TypeScript stripping, and CFG analysis |
| [`hcl-rs`](https://github.com/martinohmann/hcl-rs) | `0.20.1`, Apache-2.0 | HCL2 / Terraform expression folding & module variable binding |
| [`regorus`](https://github.com/microsoft/regorus) | `0.15.0`, MIT | Optional pure-Rust Rego evaluator for migrating Trivy/KICS/OPA IaC policies |
| [`scip`](https://github.com/scip-code/scip) | `0.10.0`, Apache-2.0 | Optional ingestion of compiler-exact symbol graphs when available in CI |
| `blake3`, `aho-corasick`, `regex-automata`, `rayon`, `rkyv` / `postcard` | MIT / Apache-2.0 | Deterministic cryptographic Merkle keys, SIMD literal prefiltering, bounded parallelism, fast canonical cache serialization |

---

## 4. OpenGrep / Semgrep rule compatibility assessment

**Question:** *Should we allow OpenGrep-compatible rules, or is it too hard / inefficient?*

**Answer:** **Allow and AOT-compile the ~95% declarative subset; refuse the slow/unsafe 5% tail.**

- **Not too hard:** `Foxguard` already proved empirically that ~2,100 of ~2,144 public
  Semgrep YAML rules parse cleanly into a Rust AST/taint representation, and OpenGrep
  `v2.0.0` itself deleted `pattern-where-python`.
- **Not inefficient — *if* compiled ahead of time:** Semgrep/OpenGrep is slow because it
  parses pattern snippets dynamically, runs rules repeatedly over files, and executes in
  a multi-process OCaml heap. By compiling YAML rules into:
  1. **One shared Aho-Corasick literal prefilter** per language (skipping 80–95% of
     irrelevant rule × file pairs before touching the AST),
  2. **One node-kind-dispatched single-pass AST automaton** per file, and
  3. **Shared `FlowIR` taint anchors** fed into our compositional SCC summary engine,
  imported OpenGrep rules inherit the exact same single-pass speed and Merkle summary
  caching as native rules.
- **Licensing discipline:** The **engine** supports compiling OpenGrep/Semgrep YAML so
  users can run their own internal rules or permissive packs (e.g., Sighthound's MIT
  rules, Trail of Bits, or org-authored rules), while **first-party bundled rules** in
  this repo (`fouine-rules`) are authored cleanly under **`Apache-2.0`** alongside the
  **`MPL-2.0`** engine ([ADR-013](adr/013-licensing-supply-chain-and-roadmap.md)),
  avoiding both Semgrep's proprietary registry licence and `opengrep-rules`'s
  `NOASSERTION` ambiguity.

---

## 5. The exact gap this project fills

No open-source tool today combines:

> **Compositional, deterministic cross-file taint** (Java, Go, Rust, JS/TS) **+**
> **cross-file IaC graph analysis** (Helm with dual template/values provenance, K8s,
> Terraform modules, Dockerfile stages) **+** **a shared CI-populated Merkle summary
> cache with early cutoff** driving **distributed CI workers, 1-second local pre-push
> checks (`hibou scan`), and sub-100ms live IDE rechecks (`fouine lsp`)** **+**
> **native Hibou SARIF suppressions, fingerprints, codeFlows, and coverage proofs**.

---

## 6. Naming decision: `fouine` (`hibouhq/fouine`)

Hibou's (`hibouhq`) ecosystem uses **lowercase French fauna names** whose character
matches the tool's role:
- **`hibou`** (*owl*) — nocturnal security intelligence watching the whole lifecycle.
- **`fouine`** (*stone marten*; verb *fouiner* = **to ferret out / snoop through hidden
  paths**) — **selected (`hibouhq/fouine`)** for the Rust SAST + IaC taint engine.

Every candidate below was checked live on **2026-12-07** against the **`crates.io` API**
(`HTTP 404` = available; `HTTP 200` = taken) and **GitHub repository search**, plus
screened for cybersecurity vendor collisions (`lynx` and `serval` are also taken as stale
2019 crates on `crates.io`). The full matrix is retained here as the naming record.

### Evaluated shortlist (Top 8) — `fouine` selected

| Status | Name | French meaning | Why it fits a Rust SAST + IaC taint scanner | CLI feel | `crates.io` (2026-12-07) | Collision / pronunciation notes |
|---|---|---|---|:---:|---|---|
| **✅ Chosen** | **`fouine`** | *Stone marten* (verb *fouiner* = **to ferret out / snoop through hidden paths**) | **Best French double-meaning:** *la fouine* slips through every hidden tunnel (= taint path & Helm/TF chain) to ferret out bugs | `fouine scan`<br>`fouine lsp` | ✅ **Free** (`404`) | Only old `pgFouine` Postgres log scripts on GitHub. Memorable, witty, unmistakably French |
| Runner-up | **`gerfaut`** | *Gyrfalcon* (largest, fastest arctic falcon) | Built for extreme speed on massive territory (2M LOC); razor-sharp aerial vision; noble raptor kin to `hibou` | `gerfaut scan`<br>`gerfaut lsp` | ✅ **Free** (`404`) | Zero security collisions; 3 zero-star repos on GitHub. Pronounced *zher-fo* (FR) / *jer-fo* (EN) |
| **3** | **`hermine`** | *Stoat / Ermine* | Lightning-fast predator hunting down burrows (dataflow paths); winter white coat symbolizes **clean, unstained (`untainted`) code**! | `hermine scan`<br>`hermine lsp` | ✅ **Free** (`404`) | Easy to spell and pronounce in both English & French; zero security tool collisions |
| **4** | **`requin`** | *Shark* (French for shark) | Apex-predator energy while aligning with French fauna naming | `requin scan`<br>`requin lsp` | ✅ **Free** (`404`) | Almost zero GitHub usage (<10★). Crisp 6-letter word |
| **5** | **`busard`** | *Harrier* (raptor that quarters fields in systematic low-altitude passes) | Literally hunts by **parallel, methodical sweeping passes** over terrain — matches parallel worker scanning & cache sweeps | `busard scan`<br>`busard lsp` | ✅ **Free** (`404`) | Zero GitHub collisions (0★); phonetic in EN & FR |
| **6** | **`scops`** | *Petit-duc scops* (Scops owl — tiny migratory `hibou`) | Direct member of the `hibou` (eared-owl) family! **5 letters**, valid in *both* French and English, and sounds like **"scopes"** (lexical/taint scopes!) | `scops scan`<br>`scops lsp` | ✅ **Free** (`404`) | Ultra-fast 5-char CLI binary! Only an old 2019 CVPR paper (`NVlabs/SCOPS`) on GitHub |
| **7** | **`autour`** | *Goshawk* (*Autour des palombes*) | Forest raptor famous for flying at high speed **through dense trees** (= **ASTs** & call trees!). Also French word *"autour"* ("around" your code) | `autour scan`<br>`autour lsp` | ✅ **Free** (`404`) | Zero GitHub collisions; great AST metaphor |
| **8** | **`effraie`** | *Chouette effraie* (Barn owl) | Silent nocturnal hunter alongside `hibou`; heart-shaped facial disc triangulates hidden prey in total darkness | `effraie scan`<br>`effraie lsp` | ✅ **Free** (`404`) | Zero GitHub collisions (0★); deeply on-brand, slightly harder for non-French speakers to spell |

### Additional verified candidates (`crates.io` FREE on 2026-12-07)

| Name | Meaning | Vibe & Trade-off | `crates.io` |
|---|---|---|---|
| **`faucon`** | *Falcon* | Universally understood in EN & FR, 6 letters, super clean — **caveat:** CrowdStrike *Falcon* is the largest commercial EDR brand, so security buyers may associate "falcon" with CrowdStrike | ✅ Free |
| **`loutre`** | *Otter* | Agile, fast river hunter; slightly playful rather than "scanner/hunter" | ✅ Free |
| **`orque`** | *Orca* | Apex pack hunter (= **distributed worker pods** hunting in coordination!); short 5-letter word | ✅ Free |
| **`murene`** | *Moray eel* (*murène*) | Reef hunter that detects scents through narrow crevices; sleek 6-letter ASCII form | ✅ Free |
| **`milan`** | *Kite* (*Milan royal*) | Sharp-eyed raptor, easy globally — **caveat:** collides in search engines with the city of Milan | ✅ Free |
| **`epervier`** | *Sparrowhawk* (*épervier*) | Agile surgical raptor; 8 letters | ✅ Free |
| **`hulotte`** | *Tawny owl* (*chouette hulotte*) | Classic French woodland owl; 0 collisions | ✅ Free |
| **`cheveche`** | *Athena's little owl* (*chevêche*) | Direct symbol of wisdom/Athena; loses accents in ASCII | ✅ Free |
| **`renard`** | *Fox* | Classic, international — **caveat:** `foxguard` already uses the fox motif in Rust SAST | ✅ Free |
| **`corbeau`** | *Raven* | Sharp, intelligent, nocturnal vibe | ✅ Free |
| **`genette`** | *Genet* | Nocturnal spotted tree-climber (AST climber!), zero collisions | ✅ Free |
| **`balbuzard`** | *Osprey* | Dives into deep water to pull out hidden prey; 9 letters (a bit long to type) | ✅ Free |
| **`grand-duc`** | *Eurasian eagle-owl* | King of `hiboux`, fierce — hyphenated binary name is slightly less ergonomic than 1 word | ✅ Free |

### Names explicitly ruled OUT (collision check)

| Name | Why ruled out |
|---|---|
| ❌ **`harfang`** | *Harfang des neiges* (snowy owl) is free on `crates.io`, **but `HarfangLab` is a prominent French EDR cybersecurity vendor** — high trademark & market confusion risk in Hibou's core EU/CRA audience. |
| ❌ **`duc`** / **`furet`** | Both already **taken (`HTTP 200`)** on `crates.io` (`duc` is also a well-known Linux disk indexer). |
| ❌ **`lynx`** / **`serval`** | Both **taken (`HTTP 200`)** on `crates.io` and heavily overloaded in tech/security. |
| ❌ **`blaireau`** | *Badger* — free on `crates.io`, but colloquial French *"un blaireau"* is a mild insult ("dork/jerk"). |

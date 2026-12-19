//! Generate and reload deterministic synthetic packs in separate processes.
//! See ADR-019 for commands and limits of this microbenchmark.
use fouine_ir::LanguageId;
use fouine_rules::CompiledRulePack;
use std::{env, fs, time::Instant};

#[allow(clippy::disallowed_methods)] // Wall clock is measured only by this benchmark.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [op, path, n, kind] if op == "build" => {
            let field = match kind.as_str() {
                "literal" => "pattern",
                "regex" => "pattern-regex",
                _ => return Err("expected literal or regex".into()),
            };
            let docs: Vec<_> = (0..n.parse::<u32>()?).map(|i| {
                let token = format!("method{:08x}", i.wrapping_mul(2654435761));
                let expr = if field == "pattern" {
                    format!("{token}($X)")
                } else {
                    format!(r"\b{token}\s*\(")
                };
                let yaml = format!("rules:\n  - id: bench/rule{i}\n    languages: [java]\n    message: Review call to {token}\n    severity: WARNING\n    {field}: '{expr}'\n    metadata:\n      cwe: CWE-89\n");
                (format!("rules/{i}.yaml"),yaml)
            }).collect();
            let refs: Vec<_> = docs.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
            let pack = CompiledRulePack::compile_yaml_documents(&refs)?;
            assert_eq!(pack.rules.len(), docs.len());
            let bytes = pack.to_bytes()?;
            println!(
                "rules={} json={} frpk={}",
                pack.rules.len(),
                serde_json::to_vec(&pack)?.len(),
                bytes.len()
            );
            fs::write(path, bytes)?;
        }
        [op, path] if op == "load" => {
            let start = Instant::now();
            let bytes = fs::read(path)?;
            let pack = CompiledRulePack::from_bytes(&bytes)?;
            println!(
                "load_ms={:.2} rules={}",
                start.elapsed().as_secs_f64() * 1000.,
                pack.rules.len()
            );
        }
        [op, path] if op == "activate" => {
            let pack = CompiledRulePack::from_bytes(&fs::read(path)?)?;
            let n = u32::try_from(pack.rules.len())?;
            if !pack.rules.iter().all(|rule| rule.regex_pattern.is_some()) {
                return Err("activate expects a synthetic regex pack".into());
            }
            // Exercise every lazy matcher once, then reuse it. Small batches
            // keep this a cache measurement rather than an output-size test.
            let sources: Vec<String> = (0..n)
                .step_by(64)
                .map(|start| {
                    (start..n.min(start + 64))
                        .map(|i| format!("method{:08x}(x);\n", i.wrapping_mul(2654435761)))
                        .collect()
                })
                .collect();
            for pass in ["first", "warm"] {
                let start = Instant::now();
                let mut hits = 0;
                for source in &sources {
                    hits += pack
                        .match_top_level_regex_rules(LanguageId::Java, None, source)
                        .len();
                }
                assert_eq!(hits, pack.rules.len());
                println!(
                    "{pass}_ms={:.2} hits={hits}",
                    start.elapsed().as_secs_f64() * 1000.
                );
            }
        }
        [op, path] if op == "probe" => {
            let pack = CompiledRulePack::from_bytes(&fs::read(path)?)?;
            let src = "class Safe {}\n".repeat(75);
            let start = Instant::now();
            for _ in 0..100 {
                let text = std::hint::black_box(src.as_str());
                assert!(!pack.needs_cst_parse(LanguageId::Java, text, false));
                assert!(
                    pack.match_top_level_regex_rules(LanguageId::Java, None, text)
                        .is_empty()
                );
            }
            println!(
                "100 negative probes_ms={:.2}",
                start.elapsed().as_secs_f64() * 1000.
            );
            let hit = "method00000000(x)";
            assert!(
                pack.needs_cst_parse(LanguageId::Java, hit, false)
                    || !pack
                        .match_top_level_regex_rules(LanguageId::Java, None, hit)
                        .is_empty()
            );
        }
        _ => {
            return Err(
                "pack_scale build FILE COUNT literal|regex or pack_scale load|probe|activate FILE"
                    .into(),
            );
        }
    }
    Ok(())
}

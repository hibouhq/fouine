#![forbid(unsafe_code)]

//! Subprocess head-to-head timing & resource benchmark runner (`fouine bench run`, `ADR-012 §6`).

use std::{path::Path, process::Command, time::Instant};

use serde::{Deserialize, Serialize};

use crate::parse_sarif_observations;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunnerSpec {
    pub name: String,
    pub command_template: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BenchRunMetrics {
    pub runner: String,
    pub cold_ms: u128,
    pub warm_ms: Option<u128>,
    pub exit_code: i32,
    pub findings_count: usize,
}

/// Runs each configured scanner command against `target` (substituting `{target}`, `{out}`,
/// `{scratch}`), recording cold and optional warm wall-clock milliseconds and SARIF finding counts.
#[allow(clippy::disallowed_methods)]
pub fn execute_bench_run(
    target: &Path,
    runners: &[RunnerSpec],
    cold_and_warm: bool,
    out_dir: &Path,
) -> Result<Vec<BenchRunMetrics>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut metrics = Vec::with_capacity(runners.len());

    for runner in runners {
        let sarif_out = out_dir.join(format!("{}.sarif", runner.name));
        let scratch = out_dir.join(format!("scratch-{}", runner.name));
        let _ = std::fs::create_dir_all(&scratch);

        let cmd_str = runner
            .command_template
            .replace("{target}", &target.display().to_string())
            .replace("{out}", &sarif_out.display().to_string())
            .replace("{scratch}", &scratch.display().to_string());

        let t0 = Instant::now();
        let status = Command::new("sh")
            .args(["-c", &cmd_str])
            .status()
            .map_err(|e| format!("failed to launch runner `{}`: {e}", runner.name))?;
        let cold_ms = t0.elapsed().as_millis();

        let warm_ms = if cold_and_warm && status.success() {
            let t1 = Instant::now();
            let _ = Command::new("sh").args(["-c", &cmd_str]).status();
            Some(t1.elapsed().as_millis())
        } else {
            None
        };

        let findings_count = std::fs::read_to_string(&sarif_out)
            .ok()
            .and_then(|s| parse_sarif_observations(&runner.name, &s).ok())
            .map(|v| v.len())
            .unwrap_or(0);

        metrics.push(BenchRunMetrics {
            runner: runner.name.clone(),
            cold_ms,
            warm_ms,
            exit_code: status.code().unwrap_or(-1),
            findings_count,
        });
    }

    Ok(metrics)
}

pub fn render_bench_run_markdown(metrics: &[BenchRunMetrics]) -> String {
    let mut md = String::from("# fouine Head-to-Head Benchmark Run\n\n");
    md.push_str("| Runner | Cold (ms) | Warm (ms) | Findings | Exit |\n");
    md.push_str("|---|---:|---:|---:|---:|\n");
    for m in metrics {
        let warm = m
            .warm_ms
            .map(|w| w.to_string())
            .unwrap_or_else(|| "—".into());
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            m.runner, m.cold_ms, warm, m.findings_count, m.exit_code
        ));
    }
    md
}

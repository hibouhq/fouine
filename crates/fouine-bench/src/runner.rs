#![forbid(unsafe_code)]

//! Subprocess head-to-head timing & resource benchmark runner (`fouine bench run`, `ADR-012 §6`).

use std::{ffi::OsString, path::Path, process::Command, time::Instant};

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

fn expand_argument(argument: &str, target: &Path, out: &Path, scratch: &Path) -> OsString {
    let mut expanded = OsString::new();
    for part in argument.split_inclusive('}') {
        if let Some(prefix) = part.strip_suffix("{target}") {
            expanded.push(prefix);
            expanded.push(target);
        } else if let Some(prefix) = part.strip_suffix("{out}") {
            expanded.push(prefix);
            expanded.push(out);
        } else if let Some(prefix) = part.strip_suffix("{scratch}") {
            expanded.push(prefix);
            expanded.push(scratch);
        } else {
            expanded.push(part);
        }
    }
    expanded
}

fn validate_runner_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid benchmark runner name `{name}`: must match [A-Za-z0-9._-]+ and not traverse paths"
        ));
    }
    Ok(())
}

/// Runs each scanner directly. Templates support shell-style quoting for grouping
/// arguments, with `{target}`, `{out}` and `{scratch}` expanded as literal paths.
/// Records cold and optional warm wall-clock milliseconds and SARIF finding counts.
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
        validate_runner_name(&runner.name)?;
        let sarif_out = out_dir.join(format!("{}.sarif", runner.name));
        let scratch = out_dir.join(format!("scratch-{}", runner.name));
        let _ = std::fs::create_dir_all(&scratch);

        let argv = shlex::split(&runner.command_template)
            .ok_or_else(|| format!("invalid quoting in runner `{}`", runner.name))?;
        let (program, args) = argv
            .split_first()
            .filter(|(program, _)| !program.is_empty())
            .ok_or_else(|| format!("missing executable in runner `{}`", runner.name))?;
        let mut command = Command::new(program);
        command.args(
            args.iter()
                .map(|arg| expand_argument(arg, target, &sarif_out, &scratch)),
        );

        let t0 = Instant::now();
        let status = command
            .status()
            .map_err(|e| format!("failed to launch runner `{}`: {e}", runner.name))?;
        let cold_ms = t0.elapsed().as_millis();

        let warm_ms = if cold_and_warm && status.success() {
            let t1 = Instant::now();
            let _ = command.status();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_paths_are_literal_single_arguments() {
        let args = shlex::split("scanner --label 'two words' --sarif-output={out} '{target}'")
            .expect("valid command");
        let target = Path::new("team's repo {out}");
        let out = Path::new("results with spaces/output.sarif");
        let scratch = Path::new("scratch");
        let args: Vec<OsString> = args
            .iter()
            .map(|arg| expand_argument(arg, target, out, scratch))
            .collect();
        assert_eq!(
            args,
            [
                "scanner",
                "--label",
                "two words",
                "--sarif-output=results with spaces/output.sarif",
                "team's repo {out}",
            ]
        );
    }
}

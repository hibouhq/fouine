#![no_main]

use libfuzzer_sys::fuzz_target;

use fouine_core::{FuelLimits, RepoPath};
use fouine_iac::helm::{HelmChartInput, render_helm_chart};

fuzz_target!(|data: &[u8]| {
    let Ok(tpl) = std::str::from_utf8(data) else {
        return;
    };
    let _ = render_helm_chart(
        &HelmChartInput {
            chart_name: "fuzz".into(),
            values_path: RepoPath::new("values.yaml").unwrap(),
            values_source: "a: 1\nitems: [1, 2, 3]\n",
            helpers: Vec::new(),
            templates: vec![(RepoPath::new("templates/t.yaml").unwrap(), tpl)],
        },
        FuelLimits::default(),
    );
});

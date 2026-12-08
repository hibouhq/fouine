#![no_main]

use libfuzzer_sys::fuzz_target;

use fouine_rules::CompiledRulePack;

fuzz_target!(|data: &[u8]| {
    let Ok(yaml) = std::str::from_utf8(data) else {
        return;
    };
    let _ = CompiledRulePack::compile_yaml_documents(&[("fuzz.yaml", yaml)]);
});

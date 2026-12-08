#![no_main]

use libfuzzer_sys::fuzz_target;

use fouine_core::{FuelLimits, RepoPath};
use fouine_ir::{ExtractionInput, LanguageFrontend};

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let limits = FuelLimits::default();
    let targets: [(&str, Box<dyn LanguageFrontend>); 5] = [
        ("f.java", Box::new(fouine_lang_java::JavaFrontend)),
        ("f.go", Box::new(fouine_lang_go::GoFrontend)),
        ("f.rs", Box::new(fouine_lang_rust::RustFrontend)),
        ("f.ts", Box::new(fouine_lang_ts::TypeScriptFrontend)),
        ("f.py", Box::new(fouine_lang_python::PythonFrontend)),
    ];
    for (name, fe) in targets {
        let path = RepoPath::new(name).unwrap();
        let _ = fe.extract_unit_facts(&ExtractionInput {
            path: &path,
            normalized_source: src,
            limits,
            known_rule_ids: None,
        });
    }
});

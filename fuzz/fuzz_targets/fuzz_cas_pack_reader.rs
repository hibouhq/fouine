#![no_main]

use libfuzzer_sys::fuzz_target;

use fouine_cache::Fpack;

fuzz_target!(|data: &[u8]| {
    let _ = Fpack::decode(data);
});

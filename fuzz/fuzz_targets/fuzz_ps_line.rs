#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        // Parsing arbitrary ps output must never panic.
        let _ = reap::infra::ps::parse_line(s);
    }
});
